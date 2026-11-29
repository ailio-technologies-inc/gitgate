# Configuration

gitgate reads everything from environment variables. A `.env` file in its working directory is read first (variables already in
the environment win). [`.env.example`](../.env.example) lists every setting with its default.

A secret setting (`GITGATE_TOKEN`, `GITGATE_APP_PRIVATE_KEY`, `GITGATE_MANAGED_SECRET`, `GITGATE_UNMANAGED_SECRET`) also takes a
`_FILE` form: a path whose contents (trimmed) are the value. Use it for Docker and Kubernetes secrets.

## Where it listens and what it serves

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_LISTEN` | `127.0.0.1:8080` | `host:port` to listen on. The Docker image sets `0.0.0.0:8080`. |
| `GITGATE_UPSTREAM` | `https://github.com` | Where git is served: github.com, or a GitHub Enterprise Server (`https://ghe.example.com`). |
| `GITGATE_API` | `https://api.github.com` | The REST API: used to find a repository's default branch and, with a GitHub App, to mint tokens. For GHES, `https://<host>/api/v3`. |
| `GITGATE_OWNERS` | (any) | Comma-separated owners (organizations or users) served. Empty serves any owner the credential reaches. A URL for another owner is a 404. |
| `GITGATE_DEFAULT_MODE` | `unmanaged` | The mode of a URL that names none (`/<owner>/<repo>.git`). `managed` or `unmanaged`. |

## The upstream credential

One of the two. If `GITGATE_APP_ID` is set the App is used; otherwise a token is required, and gitgate refuses to start with
neither.

### A personal access token

| Variable | Meaning |
| --- | --- |
| `GITGATE_TOKEN` | A fine-grained or classic personal access token. Pushes land as that user. |
| `GITGATE_TOKEN_FILE` | A file holding the token, re-read every minute, so it can be rotated in place. |

### A GitHub App

| Variable | Meaning |
| --- | --- |
| `GITGATE_APP_ID` | The App's id. |
| `GITGATE_APP_PRIVATE_KEY` / `_FILE` | The App's private key, PEM: PKCS#1 (the `.pem` GitHub gives you) or PKCS#8. A literal `\n` in the value is read as a newline, so it fits on one line. |
| `GITGATE_APP_INSTALLATION_ID` | Optional. The installation to use. Empty: gitgate looks up the installation of each owner it serves (`/orgs/<owner>/installation`, then `/users/<owner>/installation`). |
| `GITGATE_APP_PERMISSIONS` | Optional JSON object that narrows each installation token, e.g. `{"contents":"write","metadata":"read"}`. |

Installation tokens last an hour; gitgate mints one on first use, renews it with ten minutes left, and keeps it in memory only.
Pushes land as the App.

## Who may use each mode

A caller is admitted to a mode by its **address** or by presenting the mode's **secret**. The secret is sent as an HTTP Basic
password (any user name) or a Bearer token, which is what git sends for `https://user:secret@gate.example/...`. Whatever admits
a caller to managed also admits it to unmanaged; nothing admits an unmanaged caller to managed.

| Variable | Meaning |
| --- | --- |
| `GITGATE_MANAGED_FROM` | Addresses or CIDRs (comma-separated) admitted to managed. |
| `GITGATE_MANAGED_SECRET` / `_FILE` | A secret that admits to managed. |
| `GITGATE_UNMANAGED_FROM` | Addresses or CIDRs admitted to unmanaged. |
| `GITGATE_UNMANAGED_SECRET` / `_FILE` | A secret that admits to unmanaged. |
| `GITGATE_TRUSTED_PROXIES` | Addresses or CIDRs of proxies in front of gitgate. The caller's address is then the last `X-Forwarded-For` hop that is not one of them; from anyone else the header is ignored. |

With none of the four access settings, nobody is admitted: gitgate starts, logs a warning, and answers every git request with
`401`. Secrets are compared without short-circuiting. gitgate has no TLS of its own: run it on a private network, behind a TLS
proxy (Caddy, nginx, `tailscale serve`), or both.

## The unmanaged policy

An unmanaged push is read up to its command section (a few hundred bytes) before a byte goes upstream. It is refused whole, with
git's own report for each ref, if any command:

- touches a tag (unless `GITGATE_UNMANAGED_ALLOW_TAGS=true`): `unmanaged: no tags (a tag cuts a release)`;
- touches a branch matching `GITGATE_PROTECTED_BRANCHES`, or the repository's default branch (as `GITGATE_API` reports it,
  cached for 10 minutes): `unmanaged: <branch> is protected`;
- deletes a branch, when `GITGATE_UNMANAGED_ALLOW_DELETES=false`: `unmanaged: no deletes`;
- writes outside `refs/heads/`: `unmanaged: branches under refs/heads/ only`.

If the default branch cannot be learned, the push is refused rather than allowed.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_PROTECTED_BRANCHES` | `main,master,production,release/*,releases/*` | Comma-separated branch patterns; `*` matches any run of characters, `/` included. Setting it replaces the list. |
| `GITGATE_PROTECT_DEFAULT_BRANCH` | `true` | Also protect the repository's default branch. |
| `GITGATE_UNMANAGED_ALLOW_TAGS` | `false` | Allow tag pushes. |
| `GITGATE_UNMANAGED_ALLOW_DELETES` | `true` | Allow deleting ordinary branches. |

Also refused in unmanaged mode, because gitgate would not read them: a compressed push body, a signed push (`push-cert`), a
shallow push, and a command section over `GITGATE_MAX_COMMAND_BYTES`.

## Tuning and logs

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_USER_AGENT` | a current desktop browser's | Sent upstream when the caller's user agent is not git's own (`git/<version>`); git's own is passed through. |
| `GITGATE_MAX_COMMAND_BYTES` | `1048576` | The most an unmanaged push's command section may be. |
| `GITGATE_UPSTREAM_TIMEOUT_SECS` | `600` | How long to wait for the upstream's response headers. |
| `GITGATE_LOG` | `info` | A `tracing` filter, e.g. `gitgate=debug`. |
| `GITGATE_LOG_FORMAT` | `text` | `text` or `json`. |

gitgate logs one line per git request (caller address, mode, owner, repository, service, upstream status, milliseconds), one per
refused caller and one per refused push. It never logs a credential; at start it shows only the kind of credential in use.

## Endpoints

| Path | Answers |
| --- | --- |
| `GET /<mode>/<owner>/<repo>.git/info/refs?service=git-upload-pack` or `git-receive-pack`, `POST .../git-upload-pack`, `POST .../git-receive-pack` | git. `<mode>/` is optional. Nothing else of GitHub is proxied. |
| `GET /healthz` | `200 ok` while the process is up. Open to anyone who can reach the port. |
| `GET /readyz` | `200 ready` when gitgate holds an upstream credential (for the first owner in `GITGATE_OWNERS`; with a GitHub App and no installation id, that is where the installation is looked up), else `503`. |
| `GET /metrics` | Prometheus text: `gitgate_requests_total{mode}`, `gitgate_pushes_total{mode}`, `gitgate_refused_pushes_total`, `gitgate_refused_callers_total`, `gitgate_upstream_errors_total`. |

`/healthz`, `/readyz` and `/metrics` are not admission-checked: keep gitgate off networks you do not trust.

A repository the credential cannot reach is a `404`, or a `403` when GitHub says unauthorized, with a line saying so.

## Pointing git at it

For one owner, let git rewrite ordinary GitHub URLs, so existing clones, submodules and `git@github.com:` remotes just work:

```sh
git config --global url."https://gate.example/managed/acme/".insteadOf "https://github.com/acme/"
git config --global --add url."https://gate.example/managed/acme/".insteadOf "git@github.com:acme/"
git config --global --add url."https://gate.example/managed/acme/".insteadOf "ssh://git@github.com/acme/"
```

Use `/unmanaged/` instead of `/managed/` for machines that should only push branches. If a mode is admitted by secret rather
than by address, put it in the URL: `https://git:<secret>@gate.example/managed/acme/`.

## Running it

```sh
docker build -t gitgate .
docker run --env-file .env -p 8080:8080 gitgate
```

The image is a static musl binary on distroless (no shell, a non-root user). On SIGINT or SIGTERM gitgate stops accepting
connections and lets open requests finish, for up to 60 seconds.
