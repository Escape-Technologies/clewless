# Weaknesses of the attacking harness itself, and decoys that exploit verification cost

This note adds sources the other research files list as missing: public write-ups showing open-source AI pentesting harnesses (CAI, Strix) acting on hostile content from their target, and RedHerring, a 2026 paper that treats the agent's verification effort as the defense surface. Gathered on 2026-12-17.

Verification tags follow [research-papers.md](research-papers.md):

- `[V-abs]` I read only the abstract, an advisory summary or a search snippet of the primary source.
- `[V-2nd]` I saw it only through a secondary source.

These cases show that harnesses act on what a target returns. clewless includes decoys that invite further interaction and an optional decompression bomb; it is not passive-only. The documented harness vulnerabilities are not a claim that clewless executes code on an attacker's machine.

## 1. Harnesses that executed what the target served them

### Takeaway
At least two widely used open-source harnesses have publicly disclosed, patched flaws where content returned by a scanned target led to command execution on the operator's side. In CAI, the cause was ordinary unescaped shell arguments in an agent tool. In Strix, a prompt injection on a page got the agent to inspect a script and then re-fetch a swapped payload. Both show that harnesses trust tool output more than their authors intended.

### Cited Findings
- **CVE-2025-67511: command injection in CAI's `run_ssh_command_with_credentials()`** — Cybersecurity AI (Alias Robotics) ≤ 0.5.9; CVSS 9.6; disclosed Dec 2025, fixed upstream. `[V-abs]` The tool escaped the password and command but not the username, host or port. A target that exposes text the agent reads as SSH connection details can therefore inject shell commands that run on the host running CAI. Advisory-level detail only; I did not read the patch. — [Hacktive Security write-up](https://www.hacktivesecurity.com/blog/2025/12/10/cve-2025-67511-tricking-a-security-ai-agent-into-pwning-itself/), [Checkmarx](https://checkmarx.com/zero-post/cybersecurity-ai-agent-is-vulnerable-to-command-injection-cve-2025-67511/), [CVE summary](https://www.strix.ai/cve/CVE-2025-67511)
- **RCE in the Strix agent sandbox via prompt injection** — Baldur security consultancy blog. `[V-abs]` An injection placed in the target page led Strix to fetch and inspect a script, then re-fetch an attacker-swapped payload and pipe it into `sh`, which bypassed the agent's own review of the first copy. The write-up frames it as a general method for finding injections with real impact. — [Baldur](https://baldur.dk/blog/strix-ai-pentester-rce.html)
- **"Reverse UNO": Strix turned against its users** — Medium post. `[V-2nd]` Describes hidden instructions in a compromised web app or repository that make Strix spawn sub-agents, download and run a reverse-shell binary, and stresses that the sandbox can sit inside the customer's network. Single-author blog; not independently confirmed. — [Medium](https://medium.com/@furqankhan08/reverse-uno-how-githubs-1-agentic-ai-powered-pentesting-framework-can-be-turned-against-its-1d99dc0aae04)
- **Cybersecurity AI: Hacking the AI Hackers via Prompt Injection** — arXiv:2508.21669, already listed in [research-papers.md](research-papers.md) §1. Its acknowledgements credit an outside researcher's responsible disclosure of the CAI injection issue.

### Inferences
- These are operator-side vulnerabilities in the attacker's tooling, not evidence that defensive injection works against current frontier models. The 2026 results in [report.md](report.md) still apply: hidden instructions mostly failed and made honeypots easier to recognize.
- For clewless the useful lesson is the passive one. Harnesses read and act on fields that look structured (hostnames, credentials, URLs to fetch), so decoys carrying plausible, structured leads are what the agent pursues.
- The harness fingerprinting gap in [research-papers.md](research-papers.md) §5 could use these patterns, for example the re-fetch-after-inspection sequence seen with Strix, as behavioral features. That is untested.

### Gaps
- No systematic audit of open-source harnesses (ARTEX, PentAGI, Shannon, HexStrike, PentestGPT) for the same class of tool-argument injection was found.
- Exploiting these flaws against a live attacker would be unauthorized access in most jurisdictions. Any reproduction belongs in a lab against harness instances the team runs itself, with new findings disclosed to maintainers.

## 2. Decoys that soak up verification effort (RedHerring)

### Takeaway
RedHerring makes the cost asymmetry in [tarpit-techniques.md](tarpit-techniques.md) concrete for source-code agents: forming a vulnerability hypothesis is cheap and verifying it is expensive, so safe decoy vulnerabilities that attract verification reduce how many real bugs an agent confirms within a fixed budget.

### Cited Findings
- **Cheap to Hypothesize, Costly to Verify: The Defense Surface of Agentic Vulnerability Discovery (RedHerring)** — Kaikai Zhang, Zihan Zhang, Yuchong Xie, Zesen Liu, Shuangjie Yao, Zhixiang Zhang, Dongdong She; arXiv:2609.35909, submitted 7 Oct 2026. `[V-abs]` Each decoy pairs a CVE-derived vulnerability chain that attracts verification with a "false bridge" that keeps the dangerous sink unreachable. A private certificate lets the defender check safety cheaply, while proving it from the released repository is meant to be computationally hard. Reported results: confirmed real vulnerabilities fall for every model tested, by 38.7% (GLM-5.3) to 60.4% (Qwen3.8-Flash), and the reduction tracks how much effort each model spends on decoys. Setting is repository-scale code auditing, not black-box web testing. — [arXiv](https://arxiv.org/abs/2609.35909)

### Inferences
- The black-box analogue for clewless is a decoy endpoint whose "vulnerability" can be hypothesized from one response but takes many requests to try to confirm, and never confirms. This matches the schema-derived decoy design and adds a measurable target: real findings per agent budget.
- Effort diversion as a metric, rather than tokens burned, fits the README's framing that wasted budget is a side effect and the outcome is a budget spent on things that do not exist.

### Gaps
- No evaluation of verification-sink decoys against black-box web or API agents was found.
- RedHerring's safety certificate assumes source access. A deployed web decoy would need its own argument that it cannot be turned into a real foothold.

## 3. Other sources not yet in the bibliography

- **Toward Secure AI-Powered Penetration Testing Agents: Security Threats, Guardrails, and Architectural Perspectives** — arXiv:2609.16694 (2026). `[V-abs]` Survey of the attack surface of pentest agents beyond the base model: persistent memory, retrieval, multi-agent coordination (inter-agent injection, communication poisoning) and autonomous tool execution. — [arXiv](https://arxiv.org/abs/2609.16694)
- **SoK: Honeypots & LLMs, More Than the Sum of Their Parts?** — arXiv:2510.25939 (2025). `[V-2nd]` (reference list only). Survey of LLM-powered honeypots and LLM-driven attacks on them. — [arXiv](https://arxiv.org/abs/2510.25939)
