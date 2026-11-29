# gitgate

A git smart-HTTP gateway. Machines on a private network clone, fetch and push through it with **no GitHub login of their own**:
gitgate adds the credential (a personal access token or a GitHub App) and streams git to the upstream.

Every request runs in one of two modes:

| Mode | URL | May do |
| --- | --- | --- |
| **managed** | `https://gate.example/managed/<owner>/<repo>.git` | everything the credential may: any branch, tags, deletes |
| **unmanaged** | `https://gate.example/unmanaged/<owner>/<repo>.git` | fetch; push ordinary branches only |

Unmanaged is for agents and automation (a software factory, CI-like jobs): an unmanaged push may not touch the default branch,
`main`, `master`, `production`, `release/*` or `releases/*`, may not push tags (no releases), and may not write anything outside
`refs/heads/`. gitgate reads the push's commands **before a byte goes upstream** and refuses the whole push with git's own report:

```
 ! [remote rejected] main (unmanaged: main is protected)
```

A URL that names no mode gets `GITGATE_DEFAULT_MODE` (unmanaged unless set).

## Why

- One credential, many machines: nothing to log in on each box, nothing to leak from it, rotate in one place.
- A hard line for automation that branch protection alone does not draw: agents push branches, people merge.
- Fast: async Rust (tokio, hyper), bodies streamed in both directions with no buffering except an unmanaged push's command
  section (a few hundred bytes), pooled keep-alive connections upstream, HTTP/2 when the upstream offers it.

## Run

```sh
cp .env.example .env        # set a credential and who may use each mode
cargo run --release
```

or with Docker:

```sh
docker build -t gitgate .
docker run --env-file .env -p 8080:8080 gitgate
```

Then point git at it, for one owner or everything:

```sh
git config --global url."https://gate.example/managed/acme/".insteadOf "https://github.com/acme/"
git config --global --add url."https://gate.example/managed/acme/".insteadOf "git@github.com:acme/"
git clone https://github.com/acme/infra     # goes through gitgate
```

## Configure

Everything is an environment variable (a `.env` file is read first); `.env.example` lists them all with defaults. The essentials:

| Variable | Meaning |
| --- | --- |
| `GITGATE_TOKEN` / `GITGATE_TOKEN_FILE` | a personal access token; pushes land as that user |
| `GITGATE_APP_ID`, `GITGATE_APP_PRIVATE_KEY[_FILE]` | or a GitHub App; installation tokens are minted and renewed in memory |
| `GITGATE_OWNERS` | the orgs or users served (empty: any the credential reaches) |
| `GITGATE_MANAGED_FROM`, `GITGATE_MANAGED_SECRET` | who may use managed: addresses/CIDRs, or a secret sent as a Basic password or Bearer token |
| `GITGATE_UNMANAGED_FROM`, `GITGATE_UNMANAGED_SECRET` | the same for unmanaged (whatever admits managed admits unmanaged too) |
| `GITGATE_TRUSTED_PROXIES` | proxies whose `X-Forwarded-For` is believed |
| `GITGATE_PROTECTED_BRANCHES` | unmanaged's protected branch patterns (`*` matches anything) |
| `GITGATE_UPSTREAM`, `GITGATE_API` | GitHub Enterprise Server instead of github.com |

With nothing in the four access variables, nobody is admitted. gitgate has no TLS of its own: run it on a private network,
behind a TLS proxy (Caddy, nginx, a Tailscale serve), or both.

## Endpoints

- git: `GET .../info/refs?service=git-upload-pack|git-receive-pack`, `POST .../git-upload-pack|git-receive-pack`. Nothing else
  of GitHub is proxied: no API, no LFS, no web pages.
- `/healthz` (alive), `/readyz` (holds an upstream credential), `/metrics` (Prometheus text).

## Limits

- What a push may do upstream is still the credential's: a token without `workflow` scope cannot push `.github/workflows/`, and
  GitHub's branch protection applies to gitgate's credential like anyone's.
- Signed (`push-cert`), shallow and compressed pushes are refused in unmanaged mode: gitgate would not read them.
- Git LFS is not proxied.

## Develop

With [mise](https://mise.jdx.dev):

```sh
mise install          # the Rust toolchain
mise run setup        # .env from .env.example
mise run dev          # run with .env
mise run check        # fmt, clippy, tests (what CI runs)
```

`cargo test` runs the unit tests and an end-to-end suite that pushes with real git through gitgate to a local
`git http-backend` (git must be installed).

## License

MIT or Apache-2.0, at your option.
