# Reference links: papers, defensive tooling, and attacker-harness hardening

Research date: 2026-12-17. Link check: 2026-12-18.

A curated link list, grouped by use. Each entry has a one-line note on why it matters for clewless. Verification tags follow [research-papers.md](research-papers.md):

- `[V-abs]` The abstract, advisory or page was read.
- `[V-2nd]` Only a secondary source was read.

Entries already covered in depth elsewhere point to that file instead of repeating it.

## Research papers

- **AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents** — arXiv:2610.02869. Covered in [research-papers.md](research-papers.md) §1 and [tarpit-techniques.md](tarpit-techniques.md). — <https://arxiv.org/abs/2610.02869>
- **FP-Agent: Fingerprinting AI Browsing Agents** — Ethan Wang, Zubair Shafiq, Yash Vekaria; arXiv:2605.01247, 2 May 2026; CC BY 4.0. `[V-abs]` Seven AI browsing agents and human users were observed on an instrumented honey website. Browser fingerprints alone separated agents poorly when they shared a browser setup, but typing, scrolling and mouse behavior separated agents from humans and from each other. In a case study FP-Agent detected all seven agents, where Cloudflare's bot detection caught one. Relevance: behavioral features for the per-client score, for browser-driving agents. — <https://arxiv.org/abs/2605.01247>
- **Defeating Prompt Injections by Design** (CaMeL) — Debenedetti, Shumailov, Fan, Hayes, Carlini, Fabian, Kern, Shi, Terzis, Tramèr; arXiv:2503.18813, Mar 2025 (v2 Jun 2025); CC BY 4.0. `[V-abs]` Takes the control flow from the trusted user query so that retrieved data cannot change what the agent does, and enforces capability policies at tool calls. Completes 77% of AgentDojo tasks with provable security, against 84% undefended. Relevance: if attacker harnesses adopt this kind of design, injected instructions in decoys stop working. That supports clewless relying on plausible decoy content rather than injected instructions. — <https://arxiv.org/abs/2503.18813>
- **LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild** — Reworr, Dmitrii Volkov (Palisade Research); arXiv:2410.13919; CC BY 4.0. Covered in [research-papers.md](research-papers.md) §2. — <https://arxiv.org/abs/2410.13919>
- **Optimized Deployment of Honeypages Based on Multi-strategy Combinations** — Springer book chapter, DOI 10.1007/978-981-97-4519-7_12. The chapter page was reachable on 2026-12-18; the body was not read. Title only. — <https://link.springer.com/chapter/10.1007/978-981-97-4519-7_12>
- **Pricing via Processing or Combatting Junk Mail** — Cynthia Dwork, Moni Naor; CRYPTO '92, LNCS 740. Abstract checked 2026-12-18: require a user to compute a moderately hard, but not intractable, function in order to gain access to a resource, so frivolous use is costly. — <https://link.springer.com/chapter/10.1007/3-540-48071-4_10>

## Defensive tooling and technical documentation

- **Cloudflare rate limiting: best practices** — Page checked 2026-12-18. Typical configurations for login protection and API abuse. Counting characteristics on the page include Clearance UUID and IP, and rules can include or exclude IP addresses or ASNs. — <https://developers.cloudflare.com/waf/rate-limiting-rules/best-practices/>
- **Cloudflare Bot Management variables** — Page checked 2026-12-18. `cf.bot_management.score` is an integer from 1 to 99; `cf.bot_management.verified_bot` marks Cloudflare's allowlist of beneficial bots; `cf.bot_management.ja4` is a JA3/JA4 TLS fingerprint. — <https://developers.cloudflare.com/bots/reference/bot-management-variables/>
- **Thinkst Canarytokens: HTTP token** — Page checked 2026-12-18. Creating an HTTP Canarytoken returns a URL, and a browse to that URL generates an alert. — <https://docs.canarytokens.org/guide/http-token>
- **OpenCanary** (Thinkst) — README checked 2026-12-18. A multi-protocol network honeypot daemon. When an attacker interacts with it, it sends alerts. — <https://github.com/thinkst/OpenCanary>
- **Anubis** (Techaro) — README checked 2026-12-18. A web AI firewall that weighs a connection with one or more challenges to protect upstream resources from scraper bots. The README says this can block smaller scrapers and may inhibit good bots. — <https://github.com/TecharoHQ/anubis>
- **Nepenthes** — Crawler maze. Covered in [open-source-projects.md](open-source-projects.md) and [tarpit-techniques.md](tarpit-techniques.md). — <https://zadzmo.org/code/nepenthes/>
- **OpenTelemetry HTTP span semantic conventions** — Page checked 2026-12-18. The document defines semantic conventions for HTTP client and server spans. — <https://opentelemetry.io/docs/specs/semconv/http/http-spans/>
- **OWASP Automated Threat Handbook** — PDF checked 2026-12-18. The file title is "OWASP Automated Threat Handbook - Web Applications". The taxonomy codes inside the PDF were not extracted. — <https://raw.githubusercontent.com/OWASP/www-project-automated-threats-to-web-applications/master/assets/files/EN/automated-threat-handbook-EN-1v30.pdf>
- **NIST SP 800-190: Application Container Security Guide** — CSRC page checked 2026-12-18. Containers are described as operating-system virtualization combined with application packaging. The publication explains security concerns with containers and recommendations for addressing them. — <https://csrc.nist.gov/pubs/sp/800/190/final>
- **Docker rootless mode** — Page checked 2026-12-18. Runs the Docker daemon as a non-root user. Rootless mode executes the daemon and containers inside a user namespace. — <https://docs.docker.com/engine/security/rootless/>

## ARTEX: project and hardening references

- **Repository** — <https://github.com/BaaRai/ARTEX/> · **Security advisories** — <https://github.com/BaaRai/ARTEX/security/advisories>
- **Sandbox design (docs/SANDBOX.md)** — `[V-abs]` Agent commands run in disposable per-task worker containers as uid 10001, with a read-only root filesystem, all capabilities dropped, no-new-privileges and resource limits, plus optional Landlock. All worker traffic goes through a per-task egress proxy that denies by default and opens only operator-approved scope; it blocks private, loopback, link-local and cloud-metadata ranges. The panel never mounts the Docker socket. — <https://github.com/BaaRai/ARTEX/blob/HEAD/docs/SANDBOX.md>
- **GHSA-hqrc-f9r3-vvh9** — `[V-abs]` ARTEX Docker sandbox backend (Go module `github.com/Autumn-27/artex`) ≤ 0.7.1, fixed in 0.7.2. The Docker egress proxy omitted the never-list of blocked addresses, so a broad approved scope could let tasks reach cloud metadata, loopback and other tasks' proxies. SSRF (CWE-918), Moderate, published 14 Dec 2026. — <https://github.com/BaaRai/ARTEX/security/advisories/GHSA-hqrc-f9r3-vvh9>

## Strix: project and deployment references

- **Repository** — <https://github.com/usestrix/strix> · **Security page** — <https://github.com/usestrix/strix/security>
- **Issue #1753, "Sandbox container privileges allow escalation and host-network attacks"** — `[V-abs]` Argues the Docker sandbox runs with too many privileges (passwordless sudo, `host.docker.internal` mapped to the host, extra capabilities), so a prompt-injected agent could reach root and host services. Closed as "not planned" by a maintainer on 17 Nov, with no reasoning on the page. — <https://github.com/usestrix/strix/issues/1753>
- **Docker runtime (`strix/runtime/docker_client.py`)** — `[V-abs]` Starts the sandbox from a configured image with `NET_ADMIN` and `NET_RAW`, plus `SYS_ADMIN` with AppArmor unconfined when FUSE or sys-admin is needed. It bind-mounts configured host directories, maps `host.docker.internal` to the host gateway, and uses Docker's default network unless one is configured. — <https://github.com/usestrix/strix/blob/main/strix/runtime/docker_client.py>

### Note on the harness references
These describe how the attacking tools isolate themselves. The point for clewless is that sandbox quality varies widely between harnesses, so operators of weaker ones carry real risk from hostile targets. That is the operator's problem to fix upstream. clewless stays passive and does not try to use these weaknesses. See [attacker-harness-weaknesses.md](attacker-harness-weaknesses.md).
