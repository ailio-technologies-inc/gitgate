# Changelog

## 0.1.0 (unreleased)

The first release.

- A git smart-HTTP gateway for GitHub (github.com or GitHub Enterprise Server): `info/refs` and `git-upload-pack` /
  `git-receive-pack`, streamed in both directions, with the upstream credential added by gitgate. Nothing else of GitHub is
  proxied: no API, no LFS, no web pages.
- Two modes, chosen by the URL (`/managed/<owner>/<repo>.git`, `/unmanaged/...`; a URL that names none takes
  `GITGATE_DEFAULT_MODE`, unmanaged unless set). Managed does everything the credential may. Unmanaged fetches and pushes
  ordinary branches: its commands are read before a byte goes upstream, and a push that touches the default branch, a protected
  branch (`main`, `master`, `production`, `release/*`, `releases/*` by default), a tag or anything outside `refs/heads/` is
  refused whole, with git's own per-ref report.
- Credentials: a personal access token (`GITGATE_TOKEN` or a file re-read every minute) or a GitHub App, whose installation
  tokens are minted and renewed in memory.
- Callers are admitted per mode by address (IPs and CIDRs, with `X-Forwarded-For` honoured only from trusted proxies) or by a
  secret sent as a Basic password or Bearer token. With nothing configured nobody is admitted.
- `/healthz`, `/readyz` and a small Prometheus `/metrics`.
- A static musl Docker image on distroless, and release builds (Linux x86_64 and aarch64, macOS arm64 and x86_64) with a
  signed `SHA256SUMS` and an `install.sh`.
