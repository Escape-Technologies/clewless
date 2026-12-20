# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
