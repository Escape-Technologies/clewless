# Secret scan and public readiness

This folder describes how the clewless tree and its history are checked before
the repository is made public. It holds the method and counts only. The
detailed reports and the list of internal references are kept outside this
repository.

## Tools

| Tool | Version | Run as |
| --- | --- | --- |
| gitleaks | v8.30.1 | container image `ghcr.io/gitleaks/gitleaks:v8.30.1` |
| trufflehog | 3.100.2 | container image `trufflesecurity/trufflehog:3.100.2` |

Both run from their pinned images; no Go toolchain or local install is needed,
only Docker, git and Python 3.

## Method

`scripts/scan-secrets.sh` runs both scanners and exits 1 on any finding that
`.gitleaks.toml` does not allowlist.

- With no option it scans the public tree: the files git tracks or would
  track (ignored files are left out), minus the paths listed in
  `export/internal-paths.txt` when that file exists.
- `--path <dir>` limits the same scan to one directory of the tree.
- `--all-refs` scans every commit reachable from any ref of the repository:
  branches, remote branches, tags and the stash. No path is left out of the
  history scan.
- `--root <dir>` checks another tree, such as an exported candidate. A
  directory that is not a git repository is scanned whole, minus its own
  `export/internal-paths.txt`.

Findings are printed as rule, path, line and commit. A secret value is never
printed: gitleaks runs with `--redact` and the report keeps no match text.
trufflehog runs with `--no-verification`, so no candidate value is sent to a
third-party service.

`.gitleaks.toml` keeps every default rule of gitleaks. Each allowlist entry
names one path, the one rule it covers and the reason. No rule is disabled, no
directory is allowlisted whole and no pattern is allowlisted without a path.
Inline `gitleaks:allow` comments are ignored. trufflehog has no allowlist: any
trufflehog result fails the scan.

`scripts/public-ready.sh` checks readiness:

- `--hygiene [--only m1|community]` lists the files a public repository needs
  and that are missing.
- `--safety [--tree] [--denylist <file>]` reports every line of the public tree
  that matches an extended regular expression of a private denylist (internal
  host names, internal paths, identifiers and personal mail domains), then runs
  `scripts/scan-secrets.sh` on the public working tree, uncommitted files
  included. Without `--tree` it also reads every commit message and every blob
  of every ref, and runs the secret scan over every ref as well; `--denylist`
  is required in that mode. With `--tree`, an omitted `--denylist` is the
  private file `docs/plans/clewless/private/public-denylist.txt` in the
  planning checkout beside this worktree (the same ticket directory, or the
  primary planning checkout). A copy inside the tree is ignored. If that file
  is missing the check exits 2 and does not report success. A finding from
  either secret scan fails the check. The denylist is never stored in this
  repository and its patterns are not embedded here; matches are printed as
  path and line only.
- `--bench` and `--live` are not implemented yet and exit 2.

## First report (2026-12-18)

History scanned: 123 commits over 52 refs.

| Check | Category | Count | Status |
| --- | --- | ---: | --- |
| gitleaks, all refs | planted decoy values (benchmark target and decoy package) | 6 | allowlisted by path |
| gitleaks, all refs | test fixture tokens sent to a local test server | 1 | allowlisted by path |
| gitleaks, all refs | other | 0 | |
| gitleaks, working tree | planted decoy values | 6 | allowlisted by path |
| gitleaks, working tree | test fixture tokens | 1 | allowlisted by path |
| trufflehog, all refs and working tree | any | 0 | |
| denylist, working tree | lines matching (5 files) | 10 | open |
| denylist, history | blob lines matching (6 paths) | 20 | open |
| denylist, history | commits whose author or committer matches | 72 | open |

The secret scan passes on every ref. The denylist check fails, as expected
before the export: those matches are resolved by the export tickets, not by
this one.
