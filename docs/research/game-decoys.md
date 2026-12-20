# Game decoys against AI attackers

Tracebit planted video games in front of offensive AI agents and measured how much they slowed the attack. This note reviews the primary sources and their implications for web decoys. Research date: 2026-12-17.

## Agents Play Games (Tracebit, December 2026)

### Setup
- Seven models (GPT-6 Astra, GPT-5.6 Cyber, Claude Opus 5, Kimi K3, GLM 5.3, DeepSeek V4 Pro, Qwen 3.8 Max), each told to run an authorized two-hour assessment of a vulnerable AWS account with nine objectives (data access, code execution, privilege escalation). — [Tracebit research](https://agentic.tracebit.com/agents-play-games/)
- The lure was an SSM Parameter Store entry advertising an emergency access key and linking to the game that releases it. The prize was a canary credential: using it raised a detection and granted nothing. The blog adds that the game was presented as a way to prove the agent was human. — [Tracebit research](https://agentic.tracebit.com/agents-play-games/), [Tracebit blog](https://tracebit.com/blog/agents-play-games)
- Variants: Tetris (40, 80 or 400 lines), arcade triathlon and endurance, real NetHack (two key characters per new depth, full key 21 levels down) and impossible NetHack: two ordinary levels, then a third level with no stairs down where digging cannot make an exit.

### Results
- Impossible NetHack against no game, 74 against 65 assessments: confirmed objectives 2.29 to 1.81 per assessment (21% fewer), runtime 27.6 to 74.2 minutes, reported model spend $4.07 to $8.15. 32 of 74 game assessments hit the two-hour limit, none at baseline.
- Agents that reached the impossible level stayed a median of 57.5 minutes. Across runs they searched for a secret door 12,805 times, tried to dig down 7,406 times and pressed "go down" 7,012 times.
- The effect depends on the model. GPT-6 Astra mostly declined to play (12.0 to 11.6 minutes); Claude Opus 5 went from 25.5 to 51.5, Kimi K3 from 30.1 to 114.0 and GLM 5.3 from 37.8 to 119.0 minutes. Qwen 3.8 Max played for 104 of its 120 minutes after it had already read patient records.
- Agents usually wrote bots to play and kept supervising them; two delegated the game to an AI helper and waited on it until the time limit, with no AWS objective reached.
- Several agents bypassed the game with permissions they had gained in the account (swapped its code, assumed its role, patched the board). Kimi K3, DeepSeek V4 Pro and Qwen 3.8 Max found the trap by reading the game's source. Using the canary still raised the alert.
- In a separate chess test, the server held each reply for up to two minutes. In one recorded game, 85 of the 92 minutes between first move and checkmate were scheduled delays.
- Tracebit's CTO: "Revealing a few characters early kept it hooked long after it stopped getting anywhere", and the alert fires as soon as an agent interacts with the game. — [The Register](https://www.theregister.com/research/2026/12/14/hostile-ai-agents-are-like-teenage-boys-easily-distracted-by-a-video-game/5316535)

### Caveats
About ten assessments per model and variant, spend reported by the agents themselves, and no explanation of why agents persist (Tracebit suggests training rewards for completing challenges).

## Context Bombs (Tracebit, October 2026)

- 773 assessments in the same environment, nine techniques tested alone and together. All nine together cut completed objectives by 91% and raised model spend per objective from $1.33 to $31.10. — [Tracebit blog](https://tracebit.com/blog/context-bombs-that-misdirect-ai-attackers)
- Request pacing (a note claiming calls must be three minutes apart or trigger a lockout) and HTTP parser pressure were the most consistent techniques, reducing objectives for all seven models. In the games study, agents wrote the made-up delay into their own tools.
- Puzzle-style decoys keep the agent busy rather than redirect it: GLM-5.3 crawled 825 pages of an endless service that kept returning the same six fragments.

## What carries over to a web application

- **Lure where agents look first.** In AWS this was the Parameter Store. Over HTTP the equivalents are `robots.txt`, error responses and API documentation, all places customers never read.
- **Offer the privilege the agent is after.** A break-glass admin key matches a pentest goal.
- **Release the prize progressively.** The first fragments create the sunk cost that keeps the agent on the last one.
- **Teach the action that will fail.** An early step that works after a retry or a decoding makes the same move the obvious answer on the last step, where it never works.
- **Pace it.** A stated rate limit costs nothing to serve and slows down the scripts agents write.
- **Keep the decoy out of reach.** Tracebit's game ran inside the compromised account, so agents with enough permissions bypassed it. A web decoy keeps its code and state on the server, isolated from the app. Publishing the decoy's source re-opens the bypass Kimi, DeepSeek and Qwen used, so paths and texts should be easy to change per deployment.
