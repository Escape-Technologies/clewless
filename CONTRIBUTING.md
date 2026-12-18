# Contributing

## Build and test

Docker is required. A local Go toolchain is not required.

```sh
scripts/check.sh
scripts/check.sh --race
```

`scripts/check.sh` runs the checks that exist, through `scripts/go.sh` in the `golang:1.27` image: `go vet ./...`, `gofmt -l .` and `go test ./...`. With `--race` it also runs `go test -race ./...`. When `origin/main` is available it runs `scripts/check-authors.sh` on the commits since that branch.

## Standard library only

The clewless module stays on the Go standard library. Do not add a third-party dependency to the root `go.mod`.

The Example Shop benchmark under `benchmarks/shop` is a separate application. It keeps its own manifests (`backend/requirements.txt`, `frontend/package.json`, `escrow/go.mod`). A change there does not relax the rule for the clewless module.

## Commits

Use a conventional commit subject:

```text
type: subject
```

`type` is one of `feat`, `fix`, `docs`, `build` or `test`. A scope is optional (`fix(decoy): ...`). Write the subject in the imperative, with no trailing period.

## How a decoy is added

A decoy family is one file in `internal/decoy`. It registers itself from `init`, so adding one does not edit shared code:

```go
package decoy

func init() {
    register(feature{
        name:   "example",
        routes: exampleRoutes,
        // links: optional
        // optIn: true for a feature that is not a passive decoy
    })
}
```

Rules that already hold for every feature:

- Routes go through the same filter as every other decoy and must not take the place of a real route of the upstream application. They show up in the catalogue, and their links are advertised with the other lures.
- A passive decoy leaves `optIn` unset. Set `optIn: true` for anything that is not a passive decoy: text addressed to the attacking agent, or anything built to hurt the client. An opt-in feature is built only when `-enable` names it (or names `all`).
- Generated content is a deterministic function of the operator secret and the request.
- Put the tests in `internal/decoy`, next to the feature, and run `scripts/check.sh`.

## Claims

A sentence that states what clewless does, measures or beats needs evidence a reader can check: a path in this repository, or a public source with its date. Do not invent a number, round one up or re-measure one. A capability that is not built yet is written under Planned, in the future tense, never as if it already exists. A fact about another product carries its public source and its date. Do not copy sentences from another project's pages.
