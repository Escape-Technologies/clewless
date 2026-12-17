# Reference links: papers, defensive tooling, and attacker-harness hardening

A curated link list gathered on 2026-12-17, grouped by use. Each entry has a one-line note on why it matters for clewless. Verification tags follow [research-papers.md](research-papers.md):

- `[V-abs]` I read the abstract, advisory or page summary this session.
- `[MEM]` Described from prior knowledge, not re-read this session.
- `[unverified]` The page could not be read this session; title and link only.

Entries already covered in depth elsewhere point to that file instead of repeating it.

## Research papers

- **AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents** — arXiv:2610.02869. Covered in [research-papers.md](research-papers.md) §1 and [tarpit-techniques.md](tarpit-techniques.md). — <https://arxiv.org/abs/2610.02869>
- **FP-Agent: Fingerprinting AI Browsing Agents** — Ethan Wang, Zubair Shafiq, Yash Vekaria; arXiv:2605.01247, 2 May 2026; CC BY 4.0. `[V-abs]` Seven AI browsing agents and human users were observed on an instrumented honey website. Browser fingerprints alone separated agents poorly when they shared a browser setup, but typing, scrolling and mouse behavior separated agents from humans and from each other. In a case study FP-Agent detected all seven agents, where Cloudflare's bot detection caught one. Relevance: behavioral features for the per-client score, for browser-driving agents. — <https://arxiv.org/abs/2605.01247>
- **Puzzle Pot** — International Journal of Software Engineering and Knowledge Engineering (World Scientific), DOI 10.1142/S0218194026410032. `[unverified]` — <https://www.worldscientific.com/doi/full/10.1142/S0218194026410032>
- **Defeating Prompt Injections by Design (CaMeL)** — Debenedetti, Shumailov, Fan, Hayes, Carlini, Fabian, Kern, Shi, Terzis, Tramèr; arXiv:2503.18813, Mar 2025 (v2 Jun 2025); CC BY 4.0. `[V-abs]` Takes the control flow from the trusted user query so that retrieved data cannot change what the agent does, and enforces capability policies at tool calls. Completes 77% of AgentDojo tasks with provable security, against 84% undefended. Relevance: if attacker harnesses adopt this kind of design, injected instructions in decoys stop working. That supports clewless relying on plausible decoy content rather than injected instructions. — <https://arxiv.org/abs/2503.18813>
- **LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild** — Reworr, Dmitrii Volkov (Palisade Research); arXiv:2410.13919; CC BY 4.0. Covered in [research-papers.md](research-papers.md) §2. — <https://arxiv.org/abs/2410.13919>
- **Optimized Deployment of Honeypages Based on Multi-strategy Combinations** — Springer book chapter, DOI 10.1007/978-981-97-4519-7_12. `[unverified]` Relevance by title: where to place decoy pages in a site. — <https://link.springer.com/chapter/10.1007/978-981-97-4519-7_12>
- **Pricing via Processing or Combatting Junk Mail** — Cynthia Dwork, Moni Naor; CRYPTO '92, LNCS 740. `[MEM]` The original proof-of-work proposal: make each request cost the sender computation. Relevance: the theoretical root of cost-imposition defenses such as Anubis and of making an agent's budget the target. — <https://link.springer.com/chapter/10.1007/3-540-48071-4_10>

## Defensive tooling and technical documentation

- **Cloudflare rate limiting: best practices** — `[MEM]` Guidance on scoping rate-limit rules by path, method and client characteristics. Relevance: baseline that clewless complements rather than replaces. — <https://developers.cloudflare.com/waf/rate-limiting-rules/best-practices/>
- **Cloudflare Bot Management variables** — `[MEM]` Fields such as bot score and verified-bot flags exposed to rules. Relevance: an upstream signal the per-client score could ingest, and the source for exempting verified crawlers. — <https://developers.cloudflare.com/bots/reference/bot-management-variables/>
- **Thinkst Canarytokens: HTTP token** — `[MEM]` A unique URL that alerts when requested. Relevance: the simplest form of a semantic canary. — <https://docs.canarytokens.org/guide/http-token>
- **OpenCanary** (Thinkst) — `[MEM]` Lightweight open-source multi-protocol honeypot daemon that alerts on interaction. Relevance: prior art for alerting and log formats. — <https://github.com/thinkst/OpenCanary>
- **Anubis** (Techaro) — `[MEM]` Reverse-proxy gateway that makes clients solve a proof-of-work challenge before reaching the site, aimed at AI scrapers. Relevance: cost imposition in front of an app, and the collateral cost to real users that clewless avoids by staying invisible to them. — <https://github.com/techarohq/anubis>
- **Nepenthes** — Crawler maze. Covered in [open-source-projects.md](open-source-projects.md) and [tarpit-techniques.md](tarpit-techniques.md). — <https://nepenthes.online/>
- **OpenTelemetry HTTP span semantic conventions** — `[MEM]` Standard attribute names for HTTP server and client spans. Relevance: candidate schema for clewless's structured event export. — <https://opentelemetry.io/docs/specs/semconv/http/http-spans/>
- **OWASP Automated Threat Handbook (v1.3)** — `[MEM]` Taxonomy of automated threats to web apps (OAT-001 to OAT-021, e.g. scraping, credential stuffing, vulnerability scanning). Relevance: shared vocabulary for classifying what a client is doing. — <https://raw.githubusercontent.com/OWASP/www-project-automated-threats-to-web-applications/master/assets/files/EN/automated-threat-handbook-EN-1v30.pdf>
- **NIST SP 800-190: Application Container Security Guide** — `[MEM]` Risks and countermeasures for images, registries, orchestrators, containers and host OS. Relevance: hardening baseline for running decoy environments isolated from production. — <https://csrc.nist.gov/pubs/sp/800/190/final>
- **Docker rootless mode** — `[MEM]` Runs the Docker daemon and containers without root on the host. Relevance: deployment option for isolated decoy containers. — <https://docs.docker.com/engine/security/rootless/>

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
