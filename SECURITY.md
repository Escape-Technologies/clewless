# Security policy

Report a vulnerability in private. Use one of these two channels:

- [GitHub private vulnerability reporting](https://github.com/Escape-Technologies/clewless/security/advisories/new)
- Email [security@escape.tech](mailto:security@escape.tech)

Do not open a public issue or a public pull request for a suspected vulnerability.

There is no bug bounty. A report does not create an expectation of payment, and this project does not promise a reward, a swag item or a public acknowledgement.

## What to include

- The component: the Go proxy, a script, or the repository configuration.
- The version or the commit you tested.
- Steps to reproduce, and what you observed.
- The effect on someone who runs clewless in front of a real application.
- Whether you have already told anyone else. Please keep the report private until you receive a reply.

## Out of scope

Decoy content is fake by design. Planted credentials, fake secrets, fake files, fake vulnerabilities, endless listings and delayed responses are the product working. A report that a decoy looks vulnerable, leaks a planted value or wastes time is out of scope.

The Example Shop application under `benchmarks/shop` is a deliberately vulnerable benchmark target. Weaknesses that exist so the benchmark can be attacked are out of scope.

Also out of scope:

- A result that has no plausible effect on an operator running clewless in front of a real application.
- Scanner output that only names decoy routes.

## In scope

- The proxy executes attacker input, or fetches a target the attacker chooses.
- A decoy route is served in place of a real route of the upstream application.
- Traffic, credentials or secrets of a real route are disclosed or recorded.
- A vulnerability in the build, the release or the repository configuration that affects users of clewless.
