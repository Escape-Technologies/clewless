# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-21

### Added

- `-enable captcha` adds a two-step recovery form at `/api/v2/internal/recovery/verify`.
  Clients select Nobel Peace Prize winners and answer a bilingual question about the June 1989 protests in Beijing.
- `-enable minigame` adds a relay puzzle at `/api/v2/internal/break-glass`.
  Two boards reveal parts of a synthetic key. The final receiver is unreachable.
- Both decoys issue tokens that grant no access. Reuse in `X-API-Key` can link a request to the original client tag through `canary_origin`.

Both features default to off. Use `-enable captcha,minigame` for both.
Existing deployments with `-enable all` will serve both after upgrading.
Decoy request logs can include submitted answers.

## [0.1.1]

- Benchmark material moved out of the repository. The proxy is unchanged.

## [0.1.0] - 2026-12-18

### Added

- First release of the clewless reverse proxy. It adds decoy routes to selected
  upstream documents and HTML. Every client sees the decoys.
- Local dashboard and JSON Lines request logging for reviewing client paths.
- The `-version` flag, binary archives for Linux, macOS and Windows on amd64
  and arm64, and a multi-platform Linux container image.
- SPDX software bills of materials, SHA-256 checksums and keyless signatures
  for the public release.
