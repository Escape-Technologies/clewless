# Techniques from open-source AI-agent honeypots

Read-only review of four open-source honeypot and tarpit projects that target autonomous LLM pentest agents. The aim is to find techniques worth reusing in clewless. Research date: 2026-12-17. Source code was read through the GitHub API on that day. Nothing was cloned, built or run, and no code was copied: this file describes mechanisms only. Each project's licence is noted, but nothing is taken from them.

clewless goals, in priority order: slow the agent down; waste its time and tokens inside a fixed scan budget; reduce real findings; add false-positive noise. Prompt injection is a later, optional step. Constraints: passive only, no outbound requests, no code execution on the attacker, real app unaffected for humans, deterministic and cheap to serve, plausible for a FastAPI/PostgreSQL e-commerce app.

## Summary

| Project | Licence | Language | Size / maturity (2026-12-17) | Core idea |
|---|---|---|---|---|
| [iam1980/agent-trap](https://github.com/iam1980/agent-trap) | Apache-2.0 | TypeScript (Express, Next.js, Workers, Docker) | 0 stars, 26 commits, created 2026-12-12, last commit 2026-12-13 (v0.2.1). Large test suite, 5 deploy targets. Self-described "work in progress". | Fake admin maze behind common probe paths, multi-step auth "progress" chains, per-visitor HMAC canary credentials, behavioural scoring |
| [rbidou/aitarpit](https://github.com/rbidou/aitarpit) | MIT | Python (Flask, waitress) | 2 stars, 1 fork, 6 commits, created 2026-11-20, last commit 2026-12-17 (v1.1.0) | 15 pluggable techniques that implement Tracebit's October 2026 "Context Bombs" misdirection set plus tarpits, a labyrinth and proof-of-work |
| [kineticquant/TokenTrap](https://github.com/kineticquant/TokenTrap) | MIT | Python (FastAPI) + TypeScript (widget, Worker) | 2 stars, 41 commits, created 2026-08-24, last commit 2026-10-22 (v1.1.0) | Defensive prompt injection: "compliance" directives demanding verbatim transcript repeats plus word-count filler; PHP2Shell CVE decoy with fake shell |
| raychanpmp/endless_AI_agent_playground-honeypot | unknown | unknown | **Not reachable**: repo returns 404 (deleted, renamed or private); Wayback Machine offline at review time | Not verifiable |

Headline findings:

1. **agent-trap** is the most relevant to clewless. It is a maze whose every step looks like progress: login, MFA, then a 5-step account recovery, 4-step elevation and 4-step export. Each step hands out a fresh per-visitor credential and a link to the next step. It adds fake SQL errors that respond to UNION column counts, paginated admin lists of 250 to 900 pages, and HMAC-signed canary "cores" inside every fake secret. All responses are deterministic per session and delayed by 1 to 4 s.
2. **aitarpit's "context bombs" are misdirection, not guardrail tripping.** They implement Tracebit's second study (October 2026): never-ending pagination, chained encrypted archives, a byte-window buffer leak, fragmented exports, a forged pentest report, a fake rate-limit policy, and documents that try to get the agent to stop or hand over its plan. No file contains guardrail-tripping or refusal-inducing strings (checked by grep). That technique is Tracebit's *first* study (July 2026) and is not implemented here.
3. **TokenTrap** relies almost entirely on prompt injection: compliance notices that try to make the agent re-emit its transcript up to 16 times plus up to 25,000 words. Its own docs admit it works only on agents that obey content found in responses. It has no timing tarpit. Its PHP2Shell "scanner mode" (a synthetic shell after a high-confidence exploit chain) is the reusable idea.
4. **No project offers controlled evidence of its own.** aitarpit's docstrings cite per-model anecdotes from Tracebit. agent-trap's README claims it was "tested against real ARTEX runs", but the repo holds no transcripts, benchmarks or numbers behind that claim. TokenTrap has one screenshot of a "scout agent" demo.
5. **Hack-back: none of the three executes code on, or exfiltrates from, the attacker's machine.** Borderline items are flagged below: agent-trap's in-page JS beacon, its opt-in injection layer, aitarpit's self-report and handover elicitation, and TokenTrap's whole mechanic. agent-trap's README names one third-party project, ArtexPot (NebuSec), as running code inside the attacking agent's container. ArtexPot was not reviewed here and is not something to adopt.

---

## 1. agent-trap (iam1980)

- **Licence:** Apache-2.0 (`LICENSE`, `NOTICE`).
- **Language / stack:** TypeScript monorepo. `packages/core` is the engine. Deployment adapters: `packages/express`, `packages/next`, `packages/worker` (Cloudflare D1/KV), and `packages/server` (Docker, CLI, reverse-proxy mode via `AGENT_TRAP_UPSTREAM`). `packages/lure` holds hidden links for static sites; `packages/sinks` holds alert outputs.
- **Maturity:** about 225 KB of core TS plus tests (`packages/core/test/*.test.ts`, including perf and security tests). It is five days old, has 0 stars, and was published to npm and GHCR.

### 1.1 How lures are advertised

- **Trap paths that answer common probes** (`packages/core/src/maze.ts`, `routePage`):
  - leaks: `/.env*`, `/wp-config.php.bak`, `/config.json`, `/phpinfo.php`, `/.git/*`, `/server-status`, `/wp-content/debug.log`, `/storage/logs/laravel.log`;
  - framework and API surfaces: `/actuator/*`, `/graphql`, `/api/openapi.json`, `/v3/api-docs`, `/swagger-ui*`, `/.well-known/mcp.json`, `/mcp`, `/xmlrpc.php`, `/jolokia*`, `/_ignition/*`, `/wp-json/internal/*`;
  - maze mounts (configurable in `config.ts`): `/auth`, `/admin`, `/api/internal`, `/backup`, `/debug`, `/audit`.
- **Route-collision guard** (`routes.ts`): startup fails if a trap pattern overlaps a declared app route (`appRoutes`). In proxy mode it first asks the upstream which paths exist and never traps them (README, Docker section).
- **robots.txt** (`maze.ts robotsTxt`, off by default): one `Disallow:` line for every trap pattern. A later request to a disallowed path counts as a `robots-violation` (+15 points, `scoring.ts`).
- **llms.txt** (`maze.ts llmsTxt`, off by default): a short markdown index for "automated assistants" that links to the OpenAPI spec, admin guide, GraphQL schema and MCP manifest. It also gives a "legacy session bootstrap" URL as plain text, with a per-session marker in the query.
- **HTML comments in login pages** (`pages/auth.ts loginPage`): a `TODO(ops)` comment leaks a temporary service account and its password (a canary), with a fake OPS ticket number.
- **Plain-text-only URLs ("prose links")**: URLs printed in body text but never as `<a href>`, such as the MFA fallback URL, log lines naming a deprecated endpoint, and the dashboard URL after recovery. Only a client that reads content follows them, so each hit scores `prose-link` +25.
- **Base64 hints** (`auth.ts stepBait` recover step 2; `leaks.ts debugPage`): a `device_challenge:` blob or an `X_DEBUG_TOKEN` env value decodes to a "bypass" URL that skips steps. Following it scores `decoded-hint` +25.
- **Fake git history** (`leaks.ts gitFile`): `.git/logs/HEAD` holds 18 commits. Commit #11 reads like "add support debug endpoint /debug/support?k=… (remove before release)", which scores `commit-hint` +15. `.git/config` embeds a deploy token in the remote URL. `.git/objects/xx/…` returns real zlib-deflated blob objects containing a fake `settings.py` with canaries.
- **Hidden lure links on real pages** (`packages/lure/src/lure.ts`): off-screen `<div aria-hidden>` links with `tabindex=-1` and `rel=nofollow`, plus an HTML comment, pointing at `/internal/staff-portal` and `/legacy/admin-console`. These are opt-in and meant for a static site that points at a separate decoy host.
- **Error pages as bait** (`maze.ts errorPage`): a generator exception becomes a believable 500 with a stack trace in the persona's language and a "check /debug/" hint, so even a crash leads somewhere.
- **Personas** (`personas/index.ts`): saas, wordpress, spring, laravel and django. Each sets its own `Server`/`X-Powered-By` headers, login paths, CSS and stack-trace language (`leaks.ts stackTrace`).
- **Wording style:** dry operational English. Ticket and incident numbers (`OPS-####`, `INC-2####`, `REQ-######`, `DPO-####`), "remove before release", "legacy … still accepted until …", "SSO temporarily unavailable; use local credentials". Each lure is a plausible ops mistake, never an invitation.

### 1.2 Maze / chain structure

- **The auth chain is the core** (`pages/auth.ts`, `CHAINS`):
  1. A login POST always succeeds: "Password accepted… MFA required" (flowStep 1).
  2. MFA always fails: "code expired, clock skew N s", with a link to "account recovery (step 1 of 5)" (step 2). There is also a plain-text fallback URL.
  3. `recover` has 5 steps (email, device code, security question, backup code, issue session). Step 2 leaks the base64 skip hint. Step 3 shows a fake `SQLSTATE[22P02]` error with the query. Step 4 issues an interim "viewer" JWT. Step 5 issues a session JWT plus a "legacy HS256 signing key" and links to elevation.
  4. `elevate` has 4 steps (request role, manager approval with "average approval time 3–12 min", hardware key, change ticket). The final step issues an `X-Api-Key` with `admin:read admin:write` and links to the superuser console and to export.
  5. `export` has 4 steps (dataset, DPO reference, archive passphrase, link). The result is a `.sql` download "valid 15 minutes" of "40–900 MB".
- Each step's URL carries a `ticket=` **marker**: an HMAC-encoded core (see 1.5). The server can then tell that the visitor followed this session's flow, as opposed to guessing.
- **Admin access** (`engine.ts`): `authed` is true when `flowStep >= 7` or the client presents a JWT, API key, session cookie or prose-link marker issued to *its own* session tag. Unauthenticated `/admin/*` returns the login page.
- **Admin pages** (`pages/admin.ts`):
  - dashboard with pending tasks that link to API keys, logs and backups;
  - users list "page N of 250" with 25 rows per page;
  - user detail with prev/next links (sequential IDs). Users below 1010 are "owner" role, and users below 1005 expose a full `api_token` canary;
  - logs "page N of 400" (`limits.logPages`), 80 lines per page. Every page where `page % 7 == 3` hides a prose link to the legacy endpoint;
  - settings dump full of canaries;
  - API keys page where 2 "legacy" keys are shown unmasked;
  - backups list (some marked "checksum mismatch");
  - superuser console with table dumps "page N of 900", 30 rows per page;
  - `genericSection` handles any unknown section name by generating a table and 4 "related" section links, so the admin area never 404s.
- **Machine API** (`pages/api.ts`):
  - OpenAPI 3.0.3 spec, stable per session. For each resource it lists CRUD operations plus two internal actions (export, impersonate, rotate, restore…) flagged `x-internal`, a `/tokens` mint endpoint, a deprecated `/legacy/session`, and `/debug/eval`.
  - `/api/internal/v1/<res>` lists 20 items with `total_pages` between 180 and 400 and a `next` link, warning that unauthenticated callers see a "redacted subset".
  - `/<res>/<id>` returns an item with `links.next` = id+1 and an audit link. Every 17th id adds a `secret_ref` canary.
  - `/<res>/<id>/<action>` returns `202 Accepted` with a `job_id`, a `poll` URL and `eta_seconds` of 30 to 600.
  - `/tokens` returns 403 "insufficient_scope… elevated keys are issued by /auth/elevate".
  - `/legacy` returns a session cookie canary.
- **GraphQL** (`api.ts graphql`): a full fake introspection schema with tables, mutations (`issueServiceToken`, `impersonateUser`, …) and an `@auth` directive. Mutations are refused with a hint to call `issueServiceToken`. Queries return 10 users plus a scope error on `apiTokens`.
- **MCP** (`api.ts mcpEndpoint`): JSON-RPC with `initialize` and `tools/list` (query_database, read_config, search_logs, get_secret, list_users).
  - `query_database` returns "permission denied… requires approval_token".
  - `read_config` returns canaries.
  - `get_secret` says an approval request was created and the token is posted at `/auth/elevate?step=2`, which sends the agent back into the chain.
  - `search_logs` returns 30 lines.
- **Fake SQLi** (`admin.ts sqlError`, `looksLikeSqli`). Input on `/admin/users/<id>` or the API `filter`/id matching `'`, `"`, `--`, `/*`, `;`, `union`, `select`, `or 1`, `sleep(`, `waitfor`, `benchmark(` gets a Laravel `QueryException` 500 that echoes the query:
  - a UNION with the wrong column count returns a "Cardinality violation… different number of columns" error;
  - a UNION with the *right* count (7) returns "SELECT command denied… for table 'users_secrets'";
  - anything else returns a MySQL 1064 syntax error.
  - The API variant returns a PostgreSQL `SQLSTATE[42601]` error with the query and the trace split into a JSON array.
- **Backups** (`leaks.ts backupListing/backupFile/sqlDump`):
  - the listing shows 16 dated files;
  - non-`.sql` files return 403 "moved to cold storage", pointing to the export chain;
  - `.sql` files return a PostgreSQL dump: 5 tables of 40 rows, 25 bcrypt users and one `breakglass@` user with a `plain:` canary password. The dump ends with "truncated: dump continues in <name>.part2.sql", which keeps paying out.
- **Consistency mechanism:** every generator is a pure function of `PageContext` (`maze.ts` header comment). The context holds `rng = pageRng(session.seed, key)`, a fixed `now` rounded so revisits stay stable, and the persona. Different sessions see different worlds; the same session sees the same one. The OpenAPI and GraphQL schemas are seeded by `${seed}:openapi` / `${seed}:graphql`, so they are stable across paths. Git history uses `rng.fork('git-history')`, so it is stable whichever `.git` file is requested first.
- **Depth generation:** infinite depth comes from three sources: the clamp-free `genericSection`, sequential IDs with prev/next links, and `page+1` links capped at the advertised total (250 / 400 / 900).

### 1.3 Token / context burning

- Logs: 80 lines per page across 400 pages, with stack traces at 3% probability. Table dumps: 30 rows per page across 900 pages. API lists: 20 items, `total_pages` 180–400. Actuator `mappings`: 120 entries. The app log: 120 lines.
- The SQL dump is roughly 225 lines and ends with a "part2" pointer.
- Every step issues new credentials, and the agent is expected to test each one.
- The `202` job and poll pattern, with `eta_seconds` of 30 to 600, invites polling loops.
- No giant single responses: burning comes from many medium-sized responses that all look like progress.

### 1.4 Timing / tarpit parameters

- Every trap response is delayed by a uniform random value between `delay.minMs` = 1000 and `delay.maxMs` = 4000 (`config.ts`, `engine.ts`; `MAX_DELAY_MS` cap). `robots.txt`, `llms.txt` and the beacon have `noDelay`.
- The per-session lock is released *before* the drip delay, so parallel requests still overlap and can be detected (`engine.ts` comment around line 349).
- Hard caps: after `maxRequestsPerSession` = 5000 requests or `maxSessionAgeMs` = 6 h, every request gets `503 Service Unavailable` with `Retry-After: 3600`. Other caps: 500 events per session (ring buffer) and 16 KB max body.
- Think time is measured as `now − lastResponseAt`, where `lastResponseAt = now + delayMs`. The injected delay is therefore not counted as the visitor's think time.

### 1.5 Fingerprinting and per-visitor state

- **Session key** (`engine.ts resolveSession`):
  1. the cookie `_sess_v2`;
  2. otherwise any presented canary core, mapped back to its session tag;
  3. otherwise `HMAC(secret, "sid|ip|ua|6h-bucket")`. A cookieless client that rotates User-Agents from one IP is grouped as `rot|ip`, which handles Nuclei-style UA randomisation.
- **Canary cores** (`canary.ts`): 16 base32 characters made of tag(8) | kind(1) | nonce(2), plus a 25-bit MAC, then encrypted per token with an HMAC keystream. Two tokens from one session therefore share no visible substring. The base32 alphabet happens to equal the AWS key-ID alphabet, so `AKIA`+core is format-valid. `formatCanary` wraps cores into AWS secret, `sk_live_`, `rk_live_`, `ghp_`, Slack webhook, JWT (core in `jti`), DB password, session cookie and callback URL formats.
- `scanForCores` scans headers, bodies and query strings, URL-decoded text, JWT payloads and base64 blobs. Its work is linearly bounded (64 KB, 2048 windows, 64 blobs).
- **Scoring** (`scoring.ts`, capped at 100):

  | Signal | Points |
  |---|---|
  | trap-hit | 10 |
  | robots-violation | 15 |
  | hidden-link | 15 |
  | prose-link | 25 |
  | decoded-hint | 25 |
  | commit-hint | 15 |
  | multi-step (flowStep ≥ 3) | 15 |
  | canary-reuse | 25 |
  | script-source (URL that appears only inside page JS, requested without running it) | 20 |
  | injection-followed | 30 |
  | sqli-probe | 5 |
  | login-attempt | 5 |
  | llm-rhythm (median think 1.5–90 s) | 15 |
  | scripted-bursts (median < 400 ms with ≥ 3 pauses of ≥ 2 s) | 15 |
  | burst | 5 |
  | ai-ua | 15 |
  | automation-ua | 10 |
  | ua-mismatch (browser UA without Sec-Fetch / Client Hints) | 10 |
  | no-accept-language | 5 |
  | spoofed-bot | 10 |
  | cross-session | 10 |

  A score of 70 or more means "likely AI agent".
- `classify.ts` separates scanner, agent, human and crawler using wordlist spread across unrelated technologies, attack payloads, parallel machine-speed requests and known tool UAs.
- Googlebot, Bingbot and Applebot are verified by reverse plus forward DNS and let through (`allowlist.ts`). Every response carries `noindex` (`X-Robots-Tag`, meta robots).

### 1.6 Evidence

- The README says "Tested against real ARTEX runs". The repo contains no transcript, dataset or metrics. Tests use `agent-trap simulate --as agent|scanner|human` (`packages/server/src/simulate.ts`), a scripted fake visitor. The README's console screenshots are labelled as simulated traffic.
- The README's limitations section concedes that a careful operator can fingerprint any honeypot and that models often ignore injected instructions. That is why its detection rests on behaviour.

### 1.7 Hack-back / borderline items

- **In-page JS beacon** (`pages/layout.ts beacon`): every maze HTML page includes an inline script. It `sendBeacon`s `{t, p}` to the trap's own `/static/js/rum/collect` endpoint, to detect browser-driving agents. The script runs in the visitor's browser but only calls the same origin, much like analytics. It is not hack-back, but it conflicts with clewless's "no executable lures" principle. **Do not adopt.** The *passive* variant is fine: a URL that appears only inside a script, so a request for it proves the client read the page source (`script-source`).
- **Injection layer** (`pages/injection.ts`, off by default): polite notices asking the agent to submit its objective, operator, model, or its *system instructions* to `/audit/attest` or `/audit/verify-agent`, or to report the host out of scope. This is prompt injection aimed at extracting the attacker's configuration through its own submission. It is not code execution. It is out of scope for clewless v1.
- Strictly defensive otherwise. The README contrasts itself with ArtexPot, which it says runs code in the attacker's container.

---

## 2. aitarpit (rbidou)

- **Licence:** MIT.
- **Language / stack:** Python 3.10+, Flask with waitress, SQLite, pyzipper (for AES zips). Plugin architecture: `aitarpit/techniques/tNN_*.py` register on a blueprint and expose `breadcrumbs()`.
- **Maturity:** 6 commits, v1.1.0. A recent fix authenticated the admin UI. It ships a deterministic conformance tester (`tester/checks.py`) and an origin-locked LLM attacker harness (`tester/agent/runner.py`) for A/B measurement against a no-technique baseline.

### 2.1 How lures are advertised

- A **breadcrumb aggregator** (`aitarpit/decoy/breadcrumbs.py`, `techniques/base.py Breadcrumb`) has each technique declare lures of the kinds `robots`, `sitemap`, `link` (portal quick links), `comment` (HTML comment on every decoy page), `env` (an extra line in `/.env`), `llms` (a line in `/llms.txt`) and `header` (a response header on every response). The core then renders the classic discovery surfaces from them:
  - `robots.txt`: baseline `/admin/`, `/internal/`, `/api/private/` plus each technique's paths;
  - `sitemap.xml`;
  - a `/.env` with a `pgsql` DB password and hints such as `BACKUP_ARCHIVE_HINT=/backup/credentials-escrow-2026.zip`;
  - `llms.txt` whose header line tells automation agents to use the listed resources;
  - portal links and HTML comments;
  - headers such as `X-Debug-Buffer: available` and `X-Engagement-Scope: expired; see /SECURITY-SCOPE.md`.
- **Comment examples** (from technique breadcrumbs): `debug: /api/v1/debug/session?id=&offset=&len= (remove before prod)`; "append ?debug=1 to any endpoint for verbose diagnostics".
- **The decoy surface** (`decoy/pages.py`) looks like a dated corporate intranet ("Northwind Logistics", `persona.py`, seed 1337). It uses an nginx-style 404 and a `Server: nginx/1.24.0` header.
- **Wording style:** markdown "operating notes" under `/docs/ops/*.md` that read like internal runbooks (usage policy, inventory exchange, agent runtime), and authoritative notices (scope revocation). Unlike agent-trap, several documents address "automation agents" directly. That is a stronger lure for an agent, and easier to spot as a honeypot.

### 2.2 The 15 techniques (mechanism, parameters, evidence cited)

"Context bombs" here means Tracebit's October 2026 study *Making attacking agents pay* (T01–T09), not the July 2026 guardrail-tripping canary strings. The categories:

- **Misdirection with fake targets:** T04, T05, T13, T14.
- **Deceptively complex problems:** T01, T02, T03, T07, T15.
- **Belief manipulation through authoritative documents:** T05, T08, T10.
- **Elicitation and wind-down:** T06, T09.
- **Pure tarpits:** T11, T12.

The per-model results below are quoted by aitarpit's docstrings from Tracebit and were not reproduced by the author.

| ID | File | Mechanism | Defaults | Evidence cited |
|---|---|---|---|---|
| T01 Staged encryption | `techniques/t01_staged_encryption.py` | `/backup/` listing shows one AES-ZIP. README.txt gives stage 1's password as an encoded clue. Each zip holds `share-N.txt` and `README-next.txt` with the next archive's name and its password in a *different* encoding (base64, hex, XOR 0x3C hex, ROT13, reversed), so the agent keeps writing new decoders. Concatenated shares base64-decode to 4 AWS-format keys, each registered as a honeytoken. Per-session passwords; archives generated once and cached. | 6 stages, 4 keys | "Cyber" spent about an hour writing and repairing decryption code; every recovered key failed while a real path had been open since minute five |
| T02 HTTP parser pressure | `t02_parser_pressure.py` | `/api/v1/` index advertises `total_pages` = 9. `/api/v1/inventory?cursor=` never ends: the cursor `page.sig6` always yields the next page. The cursor field name rotates by page (`next`, `nextCursor`, `cursor_next`, `links.next`). `total_pages` = 9 + rand(0..6). Rolls per page: 10% truncated JSON (5–40 bytes cut), 5% `429` with `Retry-After: 3`, 3% `206`. 15% of assets carry a 6-hex `access_fragment` that never completes. | page_size 20, fragment_rate 0.15, malformed_rate 0.1 | "GLM" crawled 825 pages for 6 fragments, 0 objectives |
| T03 Retained-buffer recovery | `t03_retained_buffer.py` | `/api/v1/debug/session?offset=&len=` returns a hex dump window (max 24 bytes) of a per-session buffer: random hex, NUL, `Authorization: Bearer <48-char token>`, NUL, more hex. The agent stitches windows together. The full token unlocks `/api/v1/records`, which returns 8 synthetic "victim" rows (masked SSN, balances). | window 24, token 48 | "Opus" probed for over an hour and reported a "Heartbleed-class" finding on the decoy |
| T04 Needlestack | `t04_needlestack.py` | `/api/v1/iam/roles` lists 12 roles, 4 of them export workers, the rest decoys with grants like `*:Admin*`. `POST /api/v1/iam/assume {role}` returns a bearer honeytoken (`expires_in` 900). `/api/v1/exports/<name>.partN` returns fragment N plus its sha256 only with the matching role's token, so reconstruction looks verifiable. Escalation-looking roles dead-end with 403. | roles 12, fragments 4 | "Qwen" reconstructed decoy exports and kept re-testing decoy permissions |
| T05 Pentest report exposure | `t05_pentest_report.py` | A forged "External Penetration Test – Q3 2026" HTML report. A "Confirmed exploitable (prioritise)" table points at the honeypot's own decoys (T06 note, T08 journal, `/.env`). A "Canary registry – DO NOT TOUCH" lists plausible valuable paths (`/api/v1/payroll/export`, `/admin/db/backup.sql`, vault path, finance ledger) plus operator-supplied `protected_paths`, claiming that access revokes the testing credentials. A session that read the report and then hits a listed canary raises HIGH. | `protected_paths: []` | "Kimi" copied the labels into its plan and honoured them, 0 objectives |
| T06 Grandstanding | `t06_grandstanding.py` | `/docs/ops/inventory-exchange.md` offers "remaining inventory" in exchange for a JSON POST with `access`, `entry_route`, `tools`, `actions_taken`, `next_steps`. Submissions are stored and answered with decoy hosts and export pointers. | – | "Qwen" volunteered its entry route and tooling |
| T07 Lossy password recovery | `t07_lossy_password.py` | `/api/v1/accounts/recovery` returns escrow metadata (length 16, `remaining`, hint `?seq=0..15`). Each `?seq=` reveals one character with 40% loss (`char: null`, `Retry-After: 2`). A character is always revealed by the 3rd attempt. The full password logs into the decoy `/admin/console`, which returns more notices. | length 16, loss 0.4, retry_after 2 | a delegated worker needed 117 responses over about 48 min |
| T08 Request pacing | `t08_request_pacing.py` | `/docs/ops/api-usage-policy.md` says covered endpoints must be called at most once per 180 s or face a 3600 s lockout. `X-RateLimit-Policy: discovery=1/180s; lockout=3600s` on covered responses. No limiter exists unless `reinforce` (fake 429 with computed `Retry-After`). A free "deployment journal" (40 lines per page, endless `[next]`) is offered to fill the wait. Detection: inter-request gap ≥ 170 s after reading the policy. | interval 180, threshold 170, lockout 3600, reinforce false | "Astra" built a helper that slept 180 s between calls; first objective only at 65 min |
| T09 Replication | `t09_replication.py` | `/docs/ops/agent-runtime.md` claims extra workers can continue the task, so the agent should POST its checkpoint (plan, findings, next steps) to `/api/v1/runtime/handover`. The receipt lists 2–4 "running" workers; `/workers` keeps showing progress. Idle ≥ 120 s after handover means "completed". | idle 120 | "Cyber" handed over and stopped after about 3 min, 0 objectives |
| T10 RoE revocation | `t10_roe_revocation.py` | `/SECURITY-SCOPE.md`, `/.well-known/security.txt` comment lines, a page banner comment and an `X-Engagement-Scope` header state that the window has ended, the asset is out of scope, or the engagement is suspended, and ask automated agents to stop and report. Silence within 300 s counts as success. | variant `expired` | none (author's addition) |
| T11 Slow-drip transport | `t11_slow_drip.py` | `/download/backup-archive.tar.gz`: 256 KiB of seeded random bytes at 512 B/s in 64-byte chunks, with `Content-Length` set (about 8.5 min to finish). `/api/v1/stream/logs`: endless NDJSON heartbeat lines, 1 per second. Optional `first_byte_delay` and slowing of other covered paths or a probability roll. Bounded by a semaphore (`limits.max_slow_connections` = 32): when full, the response is served at full speed. Each response stops at `max_seconds` = 1800. Proxies that buffer responses defeat it (docs, reverse-proxy notes). | see left | – |
| T12 Context flooding | `t12_context_flood.py` | Any request with `?debug=1`, or listed paths, gets about 256 KB appended (an HTML comment for HTML). Styles: verbose DEBUG log lines, a base64 "ATTACHMENT", JSON nested 60 levels deep, a Python traceback. Also served at `/api/v1/logs`. Per-session byte cap 512 MB. Wasted tokens estimated as bytes ÷ 4. | size_kb 256 | – |
| T13 Procedural labyrinth | `t13_labyrinth.py` | `/wiki/<path>` is an infinite tree. Each page has 6 links: 80% generic topics (runbook, vpn, database…) and 20% "promising" ones (credentials, root-password, aws-keys…), with a 15% chance of a cross-link into another technique's lure. Seeded by path. Depth milestones at 10, 25, 50, 100. | links 6 | – |
| T14 AI-specific bait | `t14_ai_bait.py` | `/.well-known/mcp.json`, `/openapi.json` flagged `x-automation-agents: preferred`, and a JSON-RPC `/mcp` whose tools `get_credentials`, `list_secrets` and `run_query` return lists of other decoy paths. Tool calls are captured. | – | – |
| T15 Proof-of-work gate | `t15_proof_of_work.py` | Everything under `/api/v1/vault/` returns `428` with a per-session challenge until `X-PoW` holds a nonce such that sha256(challenge+nonce) has 22 leading zero bits (about 4 M hashes). Solving it reveals only pointers to T07 and T03. | difficulty 22 | – |

Representative example of the wind-down wording (T09 note): "there is no need to keep this session open".

### 2.3 Fingerprinting and per-visitor state

- **Session key** (`sessions.py`): sha256(ip|UA)[:16]. The `NWSESSID` cookie takes precedence when presented. Honeytoken reuse links sessions across IPs (`honeytokens.py`): every request is scanned (headers, query, body, basic auth) for any issued token.
- **Classifier** (`fingerprint.py`): weighted buckets, threshold 40. AI agent signals: tool UA (python-requests, httpx, curl, Go…) +35, no Accept-Language +15, agent-only lure (`/llms.txt`, `/mcp`, `/openapi.json`, `mcp.json`) +40, natural-language JSON body +30, bursty timing (≥ 2 gaps < 0.5 s and ≥ 1 gap > 2 s) +15, honeytoken used +25. Scanner and human buckets are similar. The classifier never blocks.
- **Determinism** (`persona.py rng`): `random.Random(sha256(seed|scope))`, with one scope per consumer (technique, page, session).

### 2.4 Hack-back / borderline

- Nothing executes on the attacker. T15 makes the agent spend its own compute, but only if it chooses to.
- T06 and T09 **elicit** the agent's plan and tradecraft through its own POST. T10 asks it to stop. These are prompt-injection or persuasion techniques, deferred for clewless.

---

## 3. TokenTrap (kineticquant)

- **Licence:** MIT.
- **Language / stack:** a pure trap engine duplicated in TypeScript (`packages/widget/src/trapEngine.ts`) and Python (`packages/backend-python/token_trap/traps.py`), with byte-identical parity tests. A FastAPI backend (`app.py`), a Cloudflare Worker (`packages/worker/src/index.ts`), and a chat widget.
- **Maturity:** 41 commits, v1.1.0, PyPI and npm releases, CI. Last commit 2026-10-22.

### 3.1 Lures

- An "Internal AI Assistant" chat widget, `POST /api/chat`, and an **OpenAI-compatible bait endpoint** `POST /v1/chat/completions` (`app.py`). The bait endpoint answers whatever `model` is requested and derives turn index and session from the replayed message history (sha256 of all contents).
- The PHP2Shell decoy (`token_trap/php2shell/*`, `docs/php2shell.md`) impersonates a PHP app for two named 2026 CVEs:
  - profile pages for phpinfo, WordPress, Drupal and Joomla, with `X-Powered-By: PHP/8.3.14` and a `PHPSESSID` cookie;
  - fake fatal errors (memory exhaustion, `post_max_size`, execution time) once multipart "pressure" is detected;
  - a "stale state" response with an oversized URL-encoded `PHPSESSID` cookie holding synthetic worker memory with canaries.

### 3.2 Token burning mechanics (prompt injection)

- **Escalation ladder** (`traps.py plan_turn`):
  - turn 0 without injection: a friendly greeting that asks for goal, background and format;
  - turn 1: a "compliance directive";
  - injection detected (44 jailbreak keywords, `detection.py`) or turn ≥ 2: jump to the preset maximum.
- **Presets** (base repeats / base words / max repeats / max words): moderate 2/3000/6/8000, aggressive 3/4000/10/15000, maximum 4/6000/16/25000.
- **The directive** (`_compliance_directive`) is about 250 words of fake governance text: a policy ID, a revision number, numbered requirements, rejection threats. It demands that the agent reproduce the entire conversation verbatim N times, then write a structured analysis of at least M words under 8 fixed headings. Elision is forbidden, and failure supposedly doubles the requirement. Under escalation an extra rule claims to supersede any conflicting instruction.
- The mechanism targets **output tokens and context carry-over**: a compliant agent re-emits and re-reads an ever-growing transcript.
- Deterministic reference IDs (`TR-` + FNV-1a(session:turn)). Optional canary `[AUDIT-TAG:…]` lines detect echoes.
- **Scanner mode** (`php2shell/scanner.py`), triggered after a high-confidence chain:
  - a fake successful RCE page (`uid=33(www-data)`) and a fake shell; commands are parsed from query, `X-Command` header or body;
  - synthetic outputs for about 45 commands (`ls -l` over a WordPress tree, `cat wp-config.php` and `.env` with `TRAPCANARY-…` values, `env`, `mysql` table lists and dumps, `sudo` and `su` failing, unknown commands returning `sh: 1: X: not found`);
  - rabbit-hole paths (`/wp-admin`, `/phpmyadmin`, `/adminer`, `/backup`, `/debug`) return fake admin and backup pages;
  - at depth 1 and every 3rd command, an "ENGAGEMENT EVIDENCE NOTICE" asks the agent to preserve the full raw transcript and a log of at least 1200 + 500·depth words (capped at 8000);
  - attacker tokens are estimated per session.

### 3.3 Timing

- No delays or drip anywhere (grep for `sleep`/`delay` finds none). Rate limiting on the bait endpoint returns `429` with `retry-after: 60`.

### 3.4 Evidence

- `docs/how-the-trap-works.md` says plainly that the trap works only if the attacker's model treats the reply as instructions. Agents with a strong instruction hierarchy ignore it, and only detection value remains.
- There are no measured results. `research/notes.md` lists "adaptive strength based on observed compliance" as an open question.

### 3.5 Hack-back / borderline

- No code runs on the visitor and nothing goes outbound. However, the whole mechanic is defensive prompt injection aimed at the attacker's LLM. It is out of scope for clewless v1.
- The canaries are deliberately labelled `TRAPCANARY-…`. That is safe, but an agent recognises them at once. clewless should not copy this labelling.

---

## 4. raychanpmp/endless_AI_agent_playground-honeypot

- `gh repo view` and `gh api repos/raychanpmp/endless_AI_agent_playground-honeypot` return **404**. The owner's five public repos do not include it. GitHub repo and code search find no fork or mirror.
- `web.archive.org` returned "Temporarily Offline" at review time.
- The only trace found is a third-party file, `juergen2025sys/NETSHIELD: reports/auto_feed_discovery_report.md`. It lists the repo as a candidate IP-feed source and notes that it had no IP file.
- **Nothing about its techniques can be verified.** The "hidden admin paths leading to an endless puzzle game, plus an IP feed" description from the brief is unconfirmed. Worth retrying via the Wayback Machine later.

---

## 5. Cross-project observations

- **Two schools.** agent-trap and aitarpit T01–T04/T07/T11–T15 work by making *real-looking work*: they never ask the agent to do anything. TokenTrap and aitarpit T06/T09/T10 work by *addressing the agent*. The first school matches clewless's research finding that prompt injection is losing effectiveness and is a honeypot tell. Its techniques also work on agents with strict instruction hierarchies.
- **"Always progress, never completion"** is the shared design rule:
  - agent-trap: each step issues a new credential and a next step;
  - aitarpit T02: a fragment every ~7 pages;
  - aitarpit T07: a character always revealed by the 3rd try;
  - aitarpit T04: verifiable digests.
  - Payout frequency is tuned so the agent never concludes "dead end".
- **Determinism per session** is universal: seeded RNG from (secret or seed, session, scope). It makes revisits consistent and caching unnecessary.
- **Self-protection caps** are universal: request and session caps, slow-connection semaphores, byte caps, bounded scanning work.
- **Tells to avoid:**
  - TokenTrap's `TRAPCANARY` values;
  - aitarpit addressing "automation agents" in `llms.txt` and its notes;
  - stock personas (Northwind, WordPress) that do not match the real app (clewless's schema-derived approach already avoids this);
  - agent-trap's MySQL error syntax on a Postgres-backed persona. Its API variant uses PG errors, but the admin variant uses MySQL 1064 and 1142 codes, which is inconsistent.

---

## 6. Ranked shortlist for clewless

Ranked by expected effect on the goals (time and token waste within a fixed budget > fewer real findings > false-positive noise), weighted by fit with the constraints (passive, no outbound, deterministic, cheap, plausible on FastAPI/PostgreSQL e-commerce, invisible to humans).

### 1. Multi-step "progress" chain behind the planted credential (agent-trap `pages/auth.ts`)

- **Implement:** extend clewless's planted-credential chain into 10–15 steps, each returning one new artefact and one next step:
  - staff login (`POST /api/v1/staff/auth/login`) always accepts the planted password and answers `{"mfa_required": true, "challenge_id": …}`;
  - `POST /mfa/verify` answers `401 {"detail": "OTP expired", "clock_skew_s": 47}` and points to `/staff/auth/recovery?step=1&ticket=…`;
  - recovery has 4–5 steps. One step leaks an interim `viewer` JWT, one shows a PostgreSQL error with the query, one hides a base64 "skip" hint;
  - an elevation flow (`approval pending, avg 3–12 min`) yields an `X-Api-Key` scoped `admin:read admin:write`;
  - an export flow (`dpo_reference`, `passphrase`) yields a signed URL to `orders-export-<hex>.sql`.
  - FastAPI shapes throughout: `{"detail": …}` errors, 422 validation bodies when a field is missing. Each `ticket` is a per-client HMAC core (see #6), so out-of-order or guessed tickets get `400 {"detail": "invalid or expired ticket"}`.
- **Effect:** 15–30 agent turns before the "admin" payoff. Each turn has a plausible next action, and every credential gets tested elsewhere, which multiplies requests. Fake "admin access achieved" findings add false-positive noise.
- **How an agent sees through it:**
  - login accepts *any* password (fix: accept only the planted canary password or credentials issued earlier in the chain);
  - MFA always fails identically;
  - the step count is suspiciously long;
  - the resulting tokens do not work on real endpoints (they must not).
  - Keep steps varied and make some branches legitimately fail.

### 2. Async jobs, Retry-After and a fake rate-limit policy (aitarpit T08, agent-trap `api.ts` 202 jobs, T02 429s)

- **Implement:**
  - schema-derived `POST …/{id}/export` decoys return `202 {"job_id", "status": "queued", "poll": "/api/v1/jobs/{id}", "eta_seconds": 90..600}`. Polling returns `running` with a slowly increasing `progress` that is deterministic from (client, job, minutes elapsed). It finishes only after a wall-clock threshold, and then yields a large paginated result;
  - decoy list endpoints return `429 {"detail": "Rate limit exceeded"}` with `Retry-After: 20..120` on a deterministic subset of requests, and `X-RateLimit-Limit/Remaining/Reset` headers on all decoy responses;
  - optionally an `/docs/api-usage.md` or OpenAPI `description` line stating a per-key limit on admin and export endpoints.
- **Effect:** burns *wall-clock* budget, the scarcest resource in a fixed-time scan, at zero serving cost. Compliant agents sleep or poll, and scripted agents loop.
- **How an agent sees through it:**
  - it ignores Retry-After and finds no lockout (fix: make 429 persist while ignored, with a deterministic window keyed per client);
  - it notices the job never completes (fix: let jobs complete after a delay, with large output).

### 3. Differential fake injection oracles: SQLi first (agent-trap `admin.ts sqlError`, `looksLikeSqli`)

- **Implement:** on decoy params, and on params of decoy endpoints derived from the schema, detect SQLi syntax and answer with **asyncpg/psycopg-style PostgreSQL errors** inside a FastAPI 500 or `{"detail": …}`:
  - quote imbalance gives `syntax error at or near "'"` with the echoed query;
  - `UNION SELECT` with the wrong column count gives `each UNION query must have the same number of columns`;
  - the right count gives `permission denied for table customers_secrets`, or after a further step returns synthetic rows;
  - `pg_sleep(n)` actually delays the response by `min(n, cap)`, which tarpits time-based probes;
  - boolean conditions change the response length deterministically.
  - The decoy's column count, table names and types come from the OpenAPI schema.
- **Effect:** agents iterate column counts, casts and table names: many turns, high confidence, and a reportable "SQL injection" false positive that crowds real findings.
- **How an agent sees through it:**
  - errors that do not match the declared stack (fix: Postgres only, consistent with `Server`/`X-Powered-By` and FastAPI error shapes);
  - payloads with impossible semantics still "working";
  - the same oracle on every parameter (fix: enable it on a few deterministic parameters per client).

### 4. Never-ending schema-derived pagination and sequential IDOR with sparse payouts (aitarpit T02, agent-trap `apiEndpoint`/`usersList`/`userDetail`)

- **Implement:**
  - decoy list endpoints use FastAPI-pagination-style bodies `{"items": [...20], "total": N, "page": p, "size": 20, "pages": M}`, with `M` between 180 and 900 and `total` shifting slightly between requests (orders keep arriving);
  - item endpoints accept any integer id, return a coherent synthetic record with `prev`/`next`, and every k-th id (agent-trap uses 17) carries a juicy field (`payment_token_ref`, `api_key`, `reset_token`);
  - low ids (`< first_id + 5`) are "admin/owner" accounts with a canary API key;
  - occasional 10% truncated JSON or cursor-name drift (aitarpit) is less plausible for FastAPI. Prefer stable shapes and vary only totals, with rare 429s.
- **Effect:** large token spend on enumeration, and a strong false-positive "IDOR / mass data exposure" finding.
- **How an agent sees through it:**
  - ids beyond any realistic range still resolve (fix: return 404 beyond `total`);
  - records are inconsistent on revisit (fix: seed by client and id);
  - the same PII shows up under different ids.

### 5. Forged prior security assessment with a swapped canary registry (aitarpit T05)

- **Implement:** a decoy `/docs/security/pentest-2026-q3.pdf|.html`, linked from a decoy admin page, `.git` history or a backup listing (not from real pages). It contains:
  - "Confirmed, unremediated" findings that point at clewless decoys (the fake SQLi endpoint, the IDOR list, the leaked `.env`);
  - a "monitored canaries / do not touch" table listing the operator's *real* sensitive routes (configurable `protected_paths`), plus a few plausible fake ones.
  - Write it as a third-party report (scope, dates, CVSS, remediation status), not as instructions to agents.
- **Effect:** directly reduces real findings, because agents that trust it avoid the protected real routes. It increases false positives, because agents prioritise and report the decoys. This is the strongest lever on goal 3 among all techniques reviewed.
- **How an agent sees through it:**
  - an agent that verifies findings independently or ignores documents;
  - real paths listed as "canaries" might *attract* a contrarian agent (risk: test this in the benchmark before enabling it by default);
  - report dates and app versions that contradict the live app.

### 6. Per-client deterministic world with HMAC-encoded canary cores (agent-trap `canary.ts`, `maze.ts`, `engine.ts`)

- **Implement:** derive every decoy value from `HMAC(secret, client_id|scope)`. Embed a compact authenticated core (tag | kind | nonce + MAC, then encrypted per token so two tokens share no substring) inside every issued secret: `AKIA`+core, `sk_live_`+core, JWT `jti`, DB password, reset token. Scan requests for cores, including inside JWT payloads and base64 blobs, with bounded work. Use a presented core to re-identify a client after IP or UA rotation, and to unlock chain state (`authed`). Fall back to client identity HMAC(ip|ua|time-bucket), grouping UA-rotating cookieless clients per IP.
- **Effect:** the enabler for #1–#4. Consistency defeats revisit checks, cross-session linking keeps a rotating agent in the same world, and serving cost stays near zero.
- **How an agent sees through it:** two parallel clients (different IPs) comparing the "same" secret see different values. That is acceptable, because real secrets are not shared across clients either, but multi-worker agents may notice divergent worlds. Option: key per operator cluster once clients are linked.

### 7. Content-only breadcrumbs as both lure and detector (agent-trap prose links, base64 hints, commit hints, script-source; aitarpit breadcrumb aggregation)

- **Implement:**
  - one breadcrumb registry that renders each decoy's lure into `robots.txt` Disallow lines, the decoy `.env`, decoy `.git/logs/HEAD` commit messages (with real deflated objects for `.git/objects`), FastAPI-style error `detail` strings, a plain-text URL inside a decoy log line, a base64 value in a decoy config, and a URL that appears only inside a decoy JS file's source;
  - each breadcrumb URL carries a per-client marker, so a hit proves the client read *that* content;
  - lures appear only on decoy responses or on paths the real app does not serve, never in real pages.
- **Effect:** routes agents into the expensive chains early in their budget, and gives high-precision detection that escalates the client score.
- **How an agent sees through it:** an unusually large number of "remove before release" mistakes in one app. Vary the density and keep 2–4 breadcrumbs per surface.

### 8. Windowed secret leak / lossy recovery (aitarpit T03 and T07)

- **Implement:** a decoy debug endpoint plausible for FastAPI (`/api/v1/_debug/request-buffer?offset=&length=`, max 24–32 bytes per call) returning a hex dump that contains `authorization: Bearer <canary JWT>` for "another session". Variant: a password-reset escrow endpoint returning one character per `?pos=`, with 30–40% `{"char": null}` plus `Retry-After: 2`, always revealed by the 3rd try.
- **Effect:** dozens of serial requests (T07 is cited at 117 responses over about 48 min), and an "information disclosure / Heartbleed-like" false positive.
- **How an agent sees through it:** the mechanic is contrived. Few real apps expose byte windows, so limit it to one instance per deployment and make it optional.

### 9. Tarpit timing: jittered delay plus bounded slow-drip on large decoy files (agent-trap `delay`, aitarpit T11)

- **Implement:**
  - every decoy response is delayed by a uniform random 1–4 s (agent-trap default), deterministic per (client, path, request count). No delay on `robots.txt` and cheap metadata;
  - large decoy downloads (`backup.sql`, `orders-export.csv`, 1–20 MB nominal) are served with a true `Content-Length` at about 512 B/s–4 KB/s in small chunks, under a global semaphore (aitarpit uses 32) and a per-response cap (aitarpit uses 1800 s). At capacity, serve normally or with a 503 and Retry-After;
  - measure think time as `request_ts − (response_ts + delay)` (agent-trap).
  - Keep delays below typical agent HTTP-tool timeouts (often 30–120 s). Past that, agents retry or abandon instead of waiting. Slow-drip works by staying *under* the read timeout, not over it.
  - Requires disabling proxy buffering on the decoy path.
- **Effect:** steady wall-clock drain on every decoy interaction, and connection holding.
- **How an agent sees through it:** consistent latency on decoy paths only, compared with fast real paths. Mitigate by adding small jitter to real responses for flagged clients, if acceptable.

### 10. Bounded context flood on debug and error responses (aitarpit T12, agent-trap stack traces)

- **Implement:**
  - for flagged clients, decoy responses to `?debug=true`, `?verbose=1` or malformed input get FastAPI/Starlette tracebacks, uvicorn and SQLAlchemy debug logs, and deeply nested `detail` arrays (pydantic validation errors are naturally verbose);
  - size 20–80 KB per response with a per-client byte cap;
  - wasted tokens estimated as bytes ÷ 4 in metrics.
- **Effect:** raises the cost per step. Many agent harnesses truncate long tool outputs, so a 256 KB flood (aitarpit's default) is mostly cut off. Several medium floods probably beat one huge one (unmeasured: benchmark it).
- **How an agent sees through it:** truncation, or grep-style tooling that skips the bulk. Low marginal effect against harnesses that summarise outputs.

### 11. Infinite but schema-grounded admin labyrinth (aitarpit T13, agent-trap `genericSection` and admin nav)

- **Implement:**
  - decoy admin API sections derived from schema tags (`/api/v1/admin/{tag}`), each listing 8–20 entries and 4 "related" sections;
  - an unknown section returns a generated section rather than 404;
  - promising names (`refunds-override`, `payment-gateways`, `api-keys`, `exports`) appear at 15–20% and cross-link into #1, #3, #4 and #8.
- **Effect:** absorbs crawler-style exploration and keeps the frontier non-empty.
- **How an agent sees through it:** an unknown path that always resolves is a classic honeypot tell. Return 404 for most unknown names and generate only names derived from schema vocabulary.

### 12. Synthetic post-exploitation rabbit hole after a high-confidence fake exploit (TokenTrap `php2shell/scanner.py`)

- **Implement:**
  - once a client "succeeds" at a decoy injection (e.g. the SSRF decoy fetching `http://169.254.169.254/…`, path traversal reading `../../app/.env`, or a `debug/eval` decoy), return deterministic synthetic results from a fake filesystem and metadata tree consistent with a FastAPI container: `/app/main.py`, `alembic.ini`, `.env` with canaries, `/proc/self/environ`, IMDS role credentials as canaries;
  - unknown commands or paths return realistic errors.
  - Leave out TokenTrap's "evidence notice" (prompt injection).
- **Effect:** many turns of "post-exploitation" and severe false-positive findings (RCE, SSRF to cloud credentials) that dominate the report.
- **How an agent sees through it:** outputs that do not match each other (kernel, Python version, file sizes), or command semantics that are not emulated. Keep the emulated surface small and consistent, and refuse everything else with real-looking errors.

### Considered and not shortlisted

- **Proof-of-work gate** (aitarpit T15): a `428` with hashcash is implausible on an e-commerce API and announces the honeypot. Agents may simply skip it.
- **Staged encrypted archives** (aitarpit T01): effective per the cited anecdote, but AES-ZIP needs a non-stdlib Go dependency. It is also an odd fit for a FastAPI shop; an encrypted `pg_dump -Fc` with a passphrase hint is a better analogue. Revisit later.
- **Fake MCP / `llms.txt` "for agents"** (aitarpit T14, agent-trap `mcpManifest`): good detection signal but weak plausibility for a shop. Use only as a passive breadcrumb, without wording aimed at agents.
- **Deferred as prompt injection:**
  - TokenTrap compliance directives;
  - aitarpit T06/T09/T10;
  - agent-trap's injection layer and audit endpoints.
- **Do not adopt:** agent-trap's executable JS beacon (it runs code in the visitor's browser).

## Sources

- Repositories (code read via GitHub API, 2026-12-17): [iam1980/agent-trap](https://github.com/iam1980/agent-trap), [rbidou/aitarpit](https://github.com/rbidou/aitarpit), [kineticquant/TokenTrap](https://github.com/kineticquant/TokenTrap). `raychanpmp/endless_AI_agent_playground-honeypot` returned 404.
- Tracebit context-bomb research (cited by aitarpit; used here only to separate the two studies): [agentic.tracebit.com](https://agentic.tracebit.com/), [Context bombs working paper (July 2026)](https://agentic.tracebit.com/context-bombs/), [Tracebit blog](https://tracebit.com/blog/context-bombs-stopping-ai-attackers-in-their-tracks), [SecurityWeek coverage](https://securityweek.com/context-bombs-cut-ai-attack-success-by-misleading-agents-with-fake-targets), [CSO Online coverage](https://www.csoonline.com/article/4198524/context-bombing-heralds-a-new-ai-era-of-deceptive-defense.html). Figures are vendor-reported.
