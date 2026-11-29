# Releases

## Cutting a release

1. Bump `version` in `Cargo.toml` (and `Cargo.lock`, by building once), and give the top of [CHANGELOG.md](../CHANGELOG.md) a
   `## <version> (<date>)` heading: its section becomes the release notes.
2. Push a tag `v<version>` matching `Cargo.toml`. `.github/workflows/release.yml` then:
   - builds four targets: `cargo zigbuild` for the static Linux musl builds (x86_64 and aarch64), native macOS runners for
     `aarch64-apple-darwin` and `x86_64-apple-darwin`;
   - checks the Linux builds are static and runs `gitgate --version` where it can;
   - archives each as `gitgate-<target>.tar.gz` (the binary, `.env.example`, README, CHANGELOG, both licenses);
   - writes `SHA256SUMS` and signs it with minisign, with the trusted comment `gitgate <tag> SHA256SUMS`;
   - checks the signature against the public key in `install.sh`;
   - publishes the GitHub release. A tag with a `-` (`v0.2.0-rc.1`) is published as a prerelease.

Run by hand (Actions, release, Run workflow) the workflow only builds, which is the way to check the targets before tagging.

## Installing a release

`install.sh` downloads the archive for the machine, `SHA256SUMS` and `SHA256SUMS.minisig`; if `minisign` is installed it checks
the signature against the key built into the script, including that the trusted comment names this release's tag (so an older
release cannot be passed off as a newer one); it checks the archive's SHA-256; it installs `~/.local/bin/gitgate`.
gitgate does not update itself: install again, or pull a newer image.

To check a download by hand: `minisign -Vm SHA256SUMS -P <the key below>`, then `sha256sum -c --ignore-missing SHA256SUMS`.

## The signing key

The secret half lives in the repository's Actions secrets (`MINISIGN_SECRET_KEY`, the key file's contents, and
`MINISIGN_PASSWORD`) and in the owner's password manager, never in the repository. Make one with `minisign -G`.

The public key (also `PUBLIC_KEY` in `install.sh`, which the release workflow reads):

```
RW_REPLACE_WITH_GITGATE_MINISIGN_PUBLIC_KEY
```

> **Placeholder.** No key exists yet. Until the owner replaces this and `PUBLIC_KEY` in `install.sh` with the real public key,
> `install.sh` refuses to run and the release workflow refuses to publish.
