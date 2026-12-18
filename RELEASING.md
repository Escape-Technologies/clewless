# Releasing clewless

## Run without Go

Use this command in the README and on the landing page.

```sh
docker run --rm ghcr.io/escape-technologies/clewless:v0.1.0 -version
```

It pulls the image and prints `clewless 0.1.0`. For a native installation,
verify the release, unpack the archive for your OS and architecture from
[GitHub Releases](https://github.com/Escape-Technologies/clewless/releases)
and put `clewless` or `clewless.exe` on your PATH.

## Verify a public release

From a trusted checkout on Linux amd64 or arm64, use Bash, curl, jq, GNU
coreutils, tar, unzip, Docker with Buildx and cosign 3.

```sh
scripts/release-check.sh v0.1.0
```

The script downloads assets anonymously and uses an empty Docker configuration.
It verifies the checksum signature before checking all six archives and their
SPDX documents. It verifies the image by digest, pulls both Linux platforms
and runs the native Linux binary with `-version`.

To verify just the checksum file with its downloaded bundle, run these
commands in the release download directory.

```sh
cosign verify-blob --bundle checksums.sigstore.json \
  --certificate-identity https://github.com/Escape-Technologies/clewless/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum -c checksums.txt
```

Keyless signing creates public, persistent Sigstore transparency log records.
The certificate identifies the GitHub repository, workflow, tag, commit and
OIDC issuer. The log makes signature material, artifact digests and signing
time public. Anyone can correlate them with a release. The signing process
does not upload the archives or the GitHub token to the log.

## Maintainer steps

1. Review the version entry and date in CHANGELOG.md, check CI on the chosen
   commit and confirm Actions and GHCR write access. Run `goreleaser check`,
   `goreleaser release --snapshot --clean` with GoReleaser v2.20.6, Go from
   go.mod and Syft, then `scripts/release-check.sh --local dist/`. This
   snapshot check covers files and version only. Use it only on trusted builds.
2. For a private rehearsal, tag the approved commit with `v0.1.0-rc.1` and
   push only that tag. Only tags containing `-rc.` in a private repository
   skip signing, leave the release in draft and use the separate
   `ghcr.io/escape-technologies/clewless-rc` package. With GitHub CLI and
   Docker authenticated for private reads, run
   `scripts/release-check.sh v0.1.0-rc.1 --no-signature`.
3. After public release approval, push `v0.1.0-rc.2` in the public repository.
   The tag workflow builds a draft with the base version's changelog entry,
   publishes the image, signs the image digest and checksums, attaches the
   bundle and publishes the prerelease. Ensure the package is public and run
   `scripts/release-check.sh v0.1.0-rc.2` without credentials.
4. Tag the same verified commit and push the stable tag. Check the published
   release with the verification and Docker commands above.

```sh
git tag v0.1.0 'v0.1.0-rc.2^{commit}'
git push origin refs/tags/v0.1.0
```
