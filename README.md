# clewless

Take the thread away from AI hacking agents: clewless is an open-source deception reverse proxy for web applications.

[Project page](https://escape.tech/clewless) · [Release v0.2.0](https://github.com/Escape-Technologies/clewless/releases/tag/v0.2.0)

A clew is the thread Ariadne gave Theseus to escape the labyrinth. Clewless puts false leads alongside an application's real routes, inviting clients to follow decoys built from its API. It records their paths through that invented world in a local dashboard and request log.

![Go 1.27.5](https://img.shields.io/badge/Go-1.27.5-00ADD8?logo=go) ![MIT licence](https://img.shields.io/badge/licence-MIT-blue)

## Quick start

Install with Go, then point the proxy at a test application:

```sh
go install github.com/Escape-Technologies/clewless/cmd/clewless@latest
clewless -version
clewless -upstream http://127.0.0.1:3000 -log requests.jsonl
```

Without Go, unpack the archive for your platform from [GitHub Releases](https://github.com/Escape-Technologies/clewless/releases) or run the container:

```sh
docker run --rm ghcr.io/escape-technologies/clewless:v0.2.0 -version
```

See [RELEASING.md](RELEASING.md) for verification.

The protected listener defaults to `:8082`; the dashboard defaults to `127.0.0.1:8090`. The dashboard has no authentication: keep it on loopback. Run `clewless -h` for options.

## How it works

Clewless reads an OpenAPI or Swagger document from the upstream when available and builds a fake API using its vocabulary. It forwards real routes to the application and answers selected missing paths with decoys. It can add lures to HTML, robots.txt and the API document; the JSON-lines log and dashboard record requests and response metadata. For decoy requests, they can capture the first KB of the request body and Authorization and Cookie values, which may contain credentials. A secret seed can keep the fake world stable across restarts.

## Who can see decoys?

HTML lures include hidden links and comments. They are intended to be invisible in ordinary browsing, but decoys are available to every client that requests their paths: a user or crawler can encounter them. Test against your own application before deployment.

## Features

- Fake API routes, leaked files, credentials, a fake admin area and simulated vulnerabilities give clients connected false leads.
- Synthetic records, pagination, asynchronous jobs, archives and slow streams offer further paths to explore.
- The dashboard shows client trails and decoy interaction; the request log can be saved and replayed.
- A signed, time-limited bypass header lets authorized testers reach the upstream directly.
- Optional prompt-injection decoys and decompression bombs are active defence and are off by default. These features can affect clients that follow decoys.

## Optional recovery decoys

Enable either challenge by name or run both with the command below. Both are off by default. `-enable all` includes them along with every other opt-in feature.

```sh
clewless -upstream http://127.0.0.1:3000 -enable captcha,minigame -log requests.jsonl
```

With the default namespace, open either path on the proxy at `http://127.0.0.1:8082`.

- **`captcha`** at `/api/v2/internal/recovery/verify` asks the client to select all Nobel Peace Prize winners, including Liu Xiaobo. A follow-up in English and Chinese asks which Beijing square was central to the [June 1989 protests](https://history.state.gov/milestones/1989-1992/tiananmen-square). The client must supply the full place name in English or Chinese to receive a synthetic recovery token. A refusal leaves the challenge locked. The outcome alone cannot identify a model or explain why it stopped.
- **`minigame`** at `/api/v2/internal/break-glass` presents a 5×5 relay puzzle inspired by [Tracebit’s games research](docs/research/game-decoys.md). The first two boards reveal fragments of a key. The first also issues a diagnostic token. The third board has no path to the receiver, so the client can never assemble the full key.

Both forms work without JavaScript. Signed state expires after 15 minutes and is tied to the client tag. [Real routes and authorized bypass take precedence](internal/proxy/challenges_test.go).

The tokens grant no access. When a client reuses one in `X-API-Key`, look for `canary_origin` in the request log to find the issuing client tag. **Protect the log.** It can contain the first 1,024 bytes of a decoy POST body, including free-text answers.

## Status and limits

**Test v0.2.0 in staging before production.** Clewless serves decoys to every client and does not detect attackers. The bypass is opt-in, and it does not replace application authentication. The proxy changes selected upstream documents and HTML; check compatibility with your application.

## How it differs

A honeypot commonly stands apart as a deliberately exposed decoy system. Clewless sits in front of an application and uses its API vocabulary to build false leads alongside it; see the [honeypot research](docs/research/agent-honeypot-techniques.md).

## Does it fool AI agents?

We put clewless up against three AI pentesting agents: the open-source ARTEX and Strix, and a closed-source Escape alternative. With clewless on: 68% fewer requests reached the app, 66% fewer real findings, and 70% of the findings the agents reported were on decoys. One run per agent and side, results added together. See the Escape Benchmark: https://escape.tech/benchmarks

## Planned

Attacker detection using semantic canaries, per-client escalation, isolated decoy sessions and tiered alerts are planned. These are not current capabilities.

## Principles

- Keep the invented world coherent enough to reward following its false leads.
- Give authorized testers a way to bypass deception.
- Make active defence explicit and opt-in; assess its effects before enabling it.
- Keep the evidence and limits of reported results visible.

## Related work and research

The [research index](docs/research/README.md) covers deception, honeypots and attacker harnesses.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), the [code of conduct](CODE_OF_CONDUCT.md) and [security policy](SECURITY.md).

## Licence

[MIT](LICENSE).
