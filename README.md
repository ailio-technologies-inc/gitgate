<p align="center"><img src="docs/assets/icon.svg" width="96" height="96" alt=""></p>

<h1 align="center">gitgate</h1>

<p align="center"><strong>Every machine on your network clones and pushes to GitHub, with no GitHub login of its own.</strong><br>
A git smart-HTTP gateway that adds the credential, in two modes: managed (full access) and unmanaged (branches only). Written in Rust.</p>

<p align="center">
  <a href="#install"><strong>Install</strong></a> ·
  <a href="https://gitgate.ailio.dev">gitgate.ailio.dev</a> ·
  <a href="docs/configuration.md">Configuration</a> ·
  <a href="https://github.com/ailio-technologies-inc/gitgate/releases">Releases</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <img src="docs/assets/hero-light.svg" width="760" alt="Three machines with no GitHub login (an agent VM, a build box, a laptop) talk to gitgate. gitgate holds the token or GitHub App credential. Managed mode passes any branch, tags and deletes to GitHub; unmanaged mode passes fetches and ordinary branches and refuses main, tags and release branches.">
  </picture>
</p>

Machines on a private network point git at gitgate instead of at GitHub. gitgate adds one upstream credential (a personal
access token or a GitHub App) and streams git to GitHub in both directions, so there is nothing to sign in on each box,
nothing on it to leak, and one place to rotate. Existing clones, submodules and `git@github.com:` remotes keep working through
a `url.<base>.insteadOf` rewrite.

Every request runs in one of two modes, chosen by the URL:

| Mode | URL | May do |
| --- | --- | --- |
| **managed** | `https://gate.example/managed/<owner>/<repo>.git` | everything the credential may: any branch, tags, deletes |
| **unmanaged** | `https://gate.example/unmanaged/<owner>/<repo>.git` | fetch, and push ordinary branches only |

Unmanaged is for agents and automation (a software factory, CI-like jobs): an unmanaged push may not touch the default
branch, `main`, `master`, `production`, `release/*` or `releases/*`, may not push tags (no releases), may not delete
branches, and may not write anything outside `refs/heads/`. Optionally it may write only an agent namespace such as
`agent/{caller}/*`, only branches its caller created, and only allowlisted repositories. gitgate reads the push's commands **before a byte goes upstream** and refuses the whole push
with git's own report. A URL that names no mode gets `GITGATE_DEFAULT_MODE` (unmanaged unless set).

<p align="center">
  <img src="docs/assets/term-agent.svg" width="640" alt="On an agent VM in unmanaged mode: git push origin fix-dns creates the branch; git push origin HEAD:main is rejected with 'unmanaged: main is protected'; git push origin v1.0 is rejected with 'unmanaged: no tags (a tag cuts a release)'.">
  <br><sub><b>An agent VM, unmanaged.</b> A branch goes through; <code>main</code> and a tag are refused by the gate, before anything reaches GitHub.</sub>
</p>

## Why

- **One credential, many machines.** Nothing to log in on each box, nothing to leak from it, rotated in one place.
- **A hard line for automation** that branch protection alone does not draw: agents push branches, people merge. The refusal
  happens at the gate, in git's own `remote rejected` report, so tools and people see why.
- **Every push attributed.** Give each agent its own name and secret in a callers file: logs, metrics and a JSON audit record
  per push say who pushed what, and what GitHub actually did with each ref (GitHub answers `200` to a push it rejects ref by
  ref; gitgate reads the report as it streams by).
- **Agents open their own pull requests.** With `GITGATE_API_LEG=true`, stock `gh` works through gitgate (`GH_HOST`,
  `GH_ENTERPRISE_TOKEN`): unmanaged callers may open **draft** pull requests from branches they may push, comment, and read
  checks, with a token pinned to the repository that cannot write code. See [the API leg](docs/configuration.md#the-github-api-leg).
- **Fast.** Async Rust (tokio, hyper). Bodies stream in both directions with no buffering, except an unmanaged push's command
  section (a few hundred bytes), and the opt-in [pack content policy](docs/configuration.md#pack-content-policy), which
  spools an unmanaged push to disk to check it. Connections upstream are pooled and keep-alive, and HTTP/2 when the upstream offers it.
  In the repository's own clone benchmark (see [Benchmark](#benchmark)) cloning through gitgate took the same time as
  cloning straight from the upstream.
- **Operable.** `SIGHUP` reloads callers and policy (a kill switch for agent pushes: `GITGATE_UNMANAGED_READ_ONLY=true`),
  one JSON audit record per push, labelled Prometheus metrics.
- **Small.** One static binary, or a distroless image with no shell and a non-root user. Every setting is an environment
  variable.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/ailio-technologies-inc/gitgate/main/install.sh | sh
# or, with a current stable Rust:
cargo install --locked --git https://github.com/ailio-technologies-inc/gitgate
# or the container:
docker build -t gitgate https://github.com/ailio-technologies-inc/gitgate.git && docker run --env-file .env -p 8080:8080 gitgate
```

The script picks the release build for the machine (Linux x86_64 or aarch64, static musl; macOS Apple silicon or Intel),
checks its SHA-256 against the release's `SHA256SUMS` and, if `minisign` is installed, `SHA256SUMS`'s signature, and installs
`~/.local/bin/gitgate`. `GITGATE_VERSION=0.1.0` pins a version, `GITGATE_INSTALL_DIR` changes the directory. Details in
[docs/releases.md](docs/releases.md).

## Quick start

```sh
curl -fsSLO https://raw.githubusercontent.com/ailio-technologies-inc/gitgate/main/.env.example && mv .env.example .env
$EDITOR .env        # a credential, and who may use each mode
gitgate             # reads .env from the working directory
```

The smallest useful `.env`: a token, the owner you serve, and the network allowed to push branches.

```sh
GITGATE_LISTEN=0.0.0.0:8080
GITGATE_TOKEN_FILE=/run/secrets/github-token
GITGATE_OWNERS=acme
GITGATE_UNMANAGED_FROM=10.0.0.0/8
GITGATE_MANAGED_SECRET_FILE=/run/secrets/gitgate-managed   # people who need full access send this
```

With nothing in the four access variables, nobody is admitted. Run gitgate on a private network, behind a TLS proxy (Caddy,
nginx, `tailscale serve`), or give it a certificate itself (`GITGATE_TLS_CERT_FILE`, `GITGATE_TLS_KEY_FILE`).

Then point git at it, for one owner or for everything:

```sh
git config --global url."https://gate.example/unmanaged/acme/".insteadOf "https://github.com/acme/"
git config --global --add url."https://gate.example/unmanaged/acme/".insteadOf "git@github.com:acme/"
git clone https://github.com/acme/infra     # goes through gitgate
```

Use `/managed/` for machines that need tags and the protected branches. Where a mode is admitted by secret rather than by
address, put the secret in the URL as the password: `https://git:<secret>@gate.example/managed/acme/`.

## Configure

Everything is an environment variable (a `.env` file is read first); [`.env.example`](.env.example) lists them all with
their defaults and [docs/configuration.md](docs/configuration.md) explains each. The essentials:

| Variable | Meaning |
| --- | --- |
| `GITGATE_TOKEN` / `GITGATE_TOKEN_FILE` | a personal access token; pushes land as that user |
| `GITGATE_APP_ID`, `GITGATE_APP_PRIVATE_KEY[_FILE]` | or a GitHub App; installation tokens are minted and renewed in memory |
| `GITGATE_OWNERS` | the orgs or users served (empty: any the credential reaches) |
| `GITGATE_MANAGED_FROM`, `GITGATE_MANAGED_SECRET` | who may use managed: addresses/CIDRs, or a secret sent as a Basic password or Bearer token |
| `GITGATE_UNMANAGED_FROM`, `GITGATE_UNMANAGED_SECRET` | the same for unmanaged (whatever admits managed admits unmanaged too) |
| `GITGATE_CALLERS_FILE` | named callers: one identity per agent, by secret hash and/or address, with its own modes and scope |
| `GITGATE_AUDIT_FILE`, `GITGATE_AUDIT_WEBHOOK` | where the per-push JSON audit records go, besides the log |
| `GITGATE_TRUSTED_PROXIES` | proxies whose `X-Forwarded-For` is believed |
| `GITGATE_PROTECTED_BRANCHES` | unmanaged's protected branch patterns (`*` matches anything) |
| `GITGATE_UNMANAGED_BRANCHES` | the only branches unmanaged may write, e.g. `agent/{caller}/*` |
| `GITGATE_UNMANAGED_REPOS`, `GITGATE_MANAGED_REPOS` | `owner/repo` globs each mode may reach |
| `GITGATE_RATE_LIMIT` | requests a minute per caller |
| `GITGATE_HOLDS` | a refused push to a protected branch can be approved by an operator and re-pushed |
| `GITGATE_API_LEG` | serve a policy-checked GitHub API (`/api/v3`, `/api/graphql`) for `gh` |
| `GITGATE_CONTENT_POLICY` | opt-in: read an unmanaged push's pack and refuse workflow changes, files outside a path scope, missing trailers, large files |
| `GITGATE_UPSTREAM`, `GITGATE_API` | GitHub Enterprise Server instead of github.com |
| `GITGATE_TLS_CERT_FILE`, `GITGATE_TLS_KEY_FILE` | serve HTTPS itself (PEM; reloaded when the files change) |
| `GITGATE_UNMANAGED_LFS_UPLOAD`, `GITGATE_LFS_MAX_OBJECT_BYTES` | whether unmanaged callers may upload Git LFS objects, and how large |
| `GITGATE_LFS_PROXY_TRANSFERS` | stream LFS objects through gitgate, for clients that can reach nothing else |
| `GITGATE_CACHE_DIR`, `GITGATE_CACHE_MAX_BYTES` | a fetch cache: clones served from a local mirror, refs still checked upstream (needs `git`) |

## How it works

- **Routing.** `GET .../info/refs?service=git-upload-pack|git-receive-pack` and `POST .../git-upload-pack|git-receive-pack`
  are the git requests served, and Git LFS's batch and locks APIs under `.../info/lfs/`. The owner must be in
  `GITGATE_OWNERS` when that is set. With the API leg on, `/api/v3/...` and `/api/graphql` are served too, under their own
  allowlist. No web pages are proxied.
- **Admission.** A caller is identified by its secret (a Basic password or Bearer token, matched against SHA-256 hashes) or its
  address (or, behind a trusted proxy, its `X-Forwarded-For` hop): a named caller from `GITGATE_CALLERS_FILE`, or the mode-wide
  `managed`/`unmanaged` settings. An unknown caller gets `401` and git's prompt for a password; a known one outside its modes
  gets `403`.
- **Outcome.** A push's response streams back untouched while gitgate reads git's report-status from a copy (plain or
  side-band), so the log, `/metrics` and the audit record carry each ref's real `ok`/`ng`.
- **Policy.** In unmanaged mode, gitgate reads a push's pkt-line commands (`<old> <new> <ref>`, up to the flush packet)
  before sending anything upstream, asks the upstream for the repository's default branch (cached for 10 minutes), and
  either refuses the whole push with a `report-status` git prints per ref, or streams the bytes it read followed by the rest
  of the body.
- **Credential.** The upstream sees a Basic `x-access-token:<token>`. With a GitHub App, gitgate signs a short-lived JWT, finds
  the owner's installation, mints an installation token for the one repository and purpose at hand (a fetch gets contents
  read; an unmanaged push contents write and never `workflows`, so GitHub itself refuses changes to `.github/workflows/`) and
  renews it with ten minutes left. A token file is re-read every minute, so it can be rotated in place.
- **Upstream user agent.** git's own (`git/<version>`) is passed through; anything else gets `GITGATE_USER_AGENT`.

<p align="center">
  <img src="docs/assets/term-gate.svg" width="560" alt="curl against managed mode without the secret gets 401 Unauthorized with 'gitgate: managed mode is not open to this caller'; the /metrics endpoint then shows request, push, refused push and refused caller counters.">
  <br><sub><b>The gate itself.</b> A caller it does not admit gets <code>401</code>; <code>/metrics</code> counts what it allowed and refused.</sub>
</p>

## Endpoints

- git: `GET .../info/refs?service=git-upload-pack|git-receive-pack`, `POST .../git-upload-pack|git-receive-pack`.
- Git LFS: `POST .../info/lfs/objects/batch`, the locks API under `.../info/lfs/locks`, and, with
  `GITGATE_LFS_PROXY_TRANSFERS`, the object transfers at `/lfs-transfer/<id>`.
- With `GITGATE_API_LEG=true`: `/api/v3/...` and `/api/graphql`, the GitHub API as GitHub Enterprise Server lays it out, so
  `gh` works with `GH_HOST`. No web pages are proxied.
- `/healthz` (alive), `/readyz` (holds an upstream credential), `/metrics` (Prometheus text). These are not admission-checked.

## Limits

- What a push may do upstream is still the credential's: a token without `workflow` scope cannot push `.github/workflows/`,
  and GitHub's branch protection applies to gitgate's credential like anyone's. Unmanaged mode is a second lock, not a
  replacement for the first.
- Signed (`push-cert`) and compressed pushes are refused in unmanaged mode: gitgate would not read them. Shallow pushes are
  fine.
- Force pushes are not refused (that needs the pack); use a GitHub ruleset on the agent namespace.
- Git LFS objects go between the client and GitHub's LFS storage directly unless `GITGATE_LFS_PROXY_TRANSFERS` is on; the
  unmanaged size limit is checked against the size a batch declares (and, with proxied transfers, the upload's length).
  Transfer URLs live in one process's memory. See [Git LFS](docs/configuration.md#git-lfs).
- gitgate has no user accounts of its own: callers are told apart by address or by secret (per mode, or per named caller).

## Benchmark

`cargo test --release --test git bench -- --ignored --nocapture` seeds a 256 MB incompressible repository in a local
`git http-backend`, then clones it three times straight from that upstream, three times through gitgate and three times
through a gitgate with the fetch cache on, and prints the best of each. One run on an arm64 Linux VM (loopback, so it
measures gitgate's overhead and not a network):

```
direct : best of 3 6.92 s, 37 MB/s
gitgate: best of 3 6.90 s, 37 MB/s
cached : best of 3 6.35 s, 40 MB/s
```

`cached` is a gitgate with the [fetch cache](docs/configuration.md#fetch-cache) on, after the first clone filled the mirror.

Your numbers will differ; the point is that streaming through gitgate adds no measurable time to the clone.

## Develop

With [mise](https://mise.jdx.dev):

```sh
mise install          # the Rust toolchain
mise run setup        # .env from .env.example
mise run dev          # run with .env
mise run check        # fmt, clippy, tests (what CI runs)
```

`cargo test` runs the unit tests and an end-to-end suite that pushes with real git through gitgate to a local
`git http-backend` (git must be installed). See [CONTRIBUTING.md](CONTRIBUTING.md); the landing page is in [`site/`](site/).
Report a vulnerability as described in [SECURITY.md](SECURITY.md).

## License

MIT or Apache-2.0, at your option.
