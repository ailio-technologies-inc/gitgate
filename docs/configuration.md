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

A personal access token cannot be narrowed per request: every fetch and push, in either mode, carries the whole token. In
unmanaged mode that means GitHub enforces only the token's own scope. A fine-grained token without the **Workflows** permission
gives the same guarantee as an App's unmanaged token (below): GitHub refuses any push that touches `.github/workflows/`.

### A GitHub App

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_APP_ID` | | The App's id. |
| `GITGATE_APP_PRIVATE_KEY` / `_FILE` | | The App's private key, PEM: PKCS#1 (the `.pem` GitHub gives you) or PKCS#8. A literal `\n` in the value is read as a newline, so it fits on one line. |
| `GITGATE_APP_INSTALLATION_ID` | (looked up) | The installation to use. Empty: gitgate looks up the installation of each owner it serves (`/orgs/<owner>/installation`, then `/users/<owner>/installation`) and remembers it. |
| `GITGATE_APP_PERMISSIONS_FETCH` | `{"contents":"read","metadata":"read"}` | The permissions of a fetch's token (`info/refs?service=git-upload-pack` and `git-upload-pack`, both modes). |
| `GITGATE_APP_PERMISSIONS_UNMANAGED` | `{"contents":"write","metadata":"read"}` | The permissions of an unmanaged push's token (`info/refs?service=git-receive-pack` and `git-receive-pack`). gitgate refuses to start if it names `workflows` anywhere. |
| `GITGATE_APP_PERMISSIONS_MANAGED` | `GITGATE_APP_PERMISSIONS`, else everything | The permissions of a managed push's token. Unset (and `GITGATE_APP_PERMISSIONS` unset too): no `permissions` are sent, so the token has everything the installation has. |
| `GITGATE_APP_PERMISSIONS` | | The older setting, now the fallback for `GITGATE_APP_PERMISSIONS_MANAGED` only. |
| `GITGATE_APP_TOKEN_SCOPE` | `repository` | `repository`: each token names the one repository it is for. `installation`: tokens name no repository (good for every repository the installation covers), still with the permissions of their purpose. |

Each permission value is a JSON object as GitHub's
[access token API](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app) takes it; an
empty object is refused (GitHub would read it as everything).

**One token per repository and purpose.** gitgate mints an installation token for each repository and purpose in use (a fetch,
an unmanaged push, a managed push), asking GitHub for that repository alone (`"repositories": ["<repo>"]`) and that purpose's
permissions. GitHub itself then refuses the token for any other repository or anything more: a fetch's token cannot push, and an
unmanaged push's token cannot touch `.github/workflows/` (GitHub requires the `workflows` permission for that), whatever gitgate's
own checks let through. In unmanaged mode the default-branch lookup (`GET /repos/<owner>/<repo>`) uses the push's token, which
is why `metadata: read` is part of the defaults; keep it if you set your own. A repository the App cannot reach (GitHub answers
the mint with `422`) is a `404` to the caller.

The App must have the permissions gitgate asks for: at least **Contents: read and write** and **Metadata: read**, plus whatever
`GITGATE_APP_PERMISSIONS_MANAGED` names. GitHub refuses to mint a token that asks for more than the installation was granted.

Tokens last an hour; gitgate mints each on first use, renews it with ten minutes left, and keeps it in memory only (at most
2,000; the expired go first, then the soonest to expire). Concurrent requests for the same repository and purpose share one
mint, and a slow mint holds up no other repository. Pushes land as the App.

**Mint rate.** Per-repository tokens mean more mints: up to three per repository per hour in use, where one per installation
used to do. GitHub rate-limits the access token endpoint per App. If an organization with many active repositories hits that
limit, set `GITGATE_APP_TOKEN_SCOPE=installation`: one token per purpose for the whole installation, so a token is good for
every repository the installation covers (the per-purpose permissions, and the `workflows` guarantee, still hold).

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
`401`. Secrets are compared without short-circuiting. Run gitgate on a private network, behind a TLS proxy (Caddy, nginx, `tailscale serve`), or with its own certificate (see
[TLS](#tls)).

## Named callers

The mode-wide settings above make every caller of a mode the same principal. A **callers file** gives each agent or machine
its own name instead, so the log, the metrics and the audit log say who pushed, one leaked secret is revoked alone, and policy
can differ per caller.

| Variable | Meaning |
| --- | --- |
| `GITGATE_CALLERS_FILE` | A TOML file of `[[caller]]` tables. Read at start and on `SIGHUP` (see [Reloading](#reloading)). |

```toml
[[caller]]
name = "agent-7"                          # letters, digits, - _ . (at most 64); in logs, metrics, the audit log
secret_sha256 = "9f86d08...0a08"          # sha256 of the secret it sends: printf %s "$SECRET" | sha256sum
modes = ["unmanaged"]                     # add "managed" for full access; unmanaged is always allowed

[[caller]]
name = "build-box"
from = ["10.1.0.0/16"]                    # identified by address alone (no secret)
modes = ["managed"]

[[caller]]
name = "laptop-ci"
secret_sha256 = "..."
from = ["192.168.4.20"]                   # with a secret too: both must match
revoked = true                            # refused from now on, without deleting the entry
```

- A caller presenting a secret is the caller whose `secret_sha256` matches it; if that caller lists `from`, the address must
  match too. Otherwise the first caller without a secret whose `from` holds the address is used. A secret that matches nobody
  is ignored (as before named callers, an admitted address needs no secret).
- The file holds hashes, never secrets, so it is not itself a credential. Make secrets long and random (for example
  `openssl rand -hex 32`); a single SHA-256 is enough for random secrets, not for passwords.
- The mode-wide settings keep working: they stand for callers named `managed` and `unmanaged`.
- A caller that is known but may not use managed mode gets `403` with a line saying to use `/unmanaged/`; an unknown caller
  gets `401` and git's password prompt, with a line naming the address gitgate saw.

## The unmanaged policy

An unmanaged push is read up to its command section (a few hundred bytes) before a byte goes upstream. It is refused whole, with
git's own report for each ref (`! [remote rejected] <ref> (<why>)`, each reason saying what to do instead), if any command:

- touches a tag (unless `GITGATE_UNMANAGED_ALLOW_TAGS=true`): `unmanaged: no tags (a tag cuts a release; ...)`;
- touches a branch matching `GITGATE_PROTECTED_BRANCHES`, or the repository's default branch (as `GITGATE_API` reports it,
  cached for 10 minutes): `unmanaged: <branch> is protected; push a branch of your own and open a pull request`;
- writes a branch outside the branch allowlist, when there is one (`GITGATE_UNMANAGED_BRANCHES` or the caller's `branches`):
  `unmanaged: agent-7 may push only branches matching agent/agent-7/*; push to e.g. agent/agent-7/<topic>`;
- deletes a branch it may not delete (see `GITGATE_UNMANAGED_ALLOW_DELETES`): `unmanaged: no deletes; ...`;
- writes outside `refs/heads/`: `unmanaged: branches under refs/heads/ only; ...`;
- updates a branch another caller owns, or one it did not create, with branch ownership on (below);
- or the caller, or the whole mode, is read-only: `unmanaged: pushes are switched off for now (read-only); ask an operator`.

If the default branch cannot be learned, the push is refused rather than allowed. The protected list and the allowlist both
apply: a protected branch stays refused even if it matches the allowlist.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_PROTECTED_BRANCHES` | `main,master,production,release/*,releases/*` | Comma-separated branch patterns; `*` matches any run of characters, `/` included. Setting it replaces the list. |
| `GITGATE_PROTECT_DEFAULT_BRANCH` | `true` | Also protect the repository's default branch. |
| `GITGATE_UNMANAGED_BRANCHES` | (any) | The only branches an unmanaged push may write, e.g. `agent/{caller}/*`. `{caller}` expands to the caller's name, so agents cannot overwrite each other's branches. Empty: any branch that is not protected. A caller's `branches` replace it. Fails closed: a branch matching nothing is refused. |
| `GITGATE_UNMANAGED_ALLOW_TAGS` | `false` | Allow tag pushes. |
| `GITGATE_UNMANAGED_ALLOW_DELETES` | `false` | `false`: no branch deletes. `true`: any branch that is not protected. `own`: only the caller's own branches, those in its `{caller}` namespace or owned by it in the ownership ledger. |
| `GITGATE_UNMANAGED_READ_ONLY` | `false` | Refuse every unmanaged push (fetches still work): a kill switch for agent pushes. |

A push from a shallow clone (`git clone --depth 1`, common in agent sandboxes) is accepted: its `shallow <oid>` lines are
read and passed on unchanged. Still refused, because gitgate would not read them: a compressed push body, a signed push
(`push-cert`), and a command section over `GITGATE_MAX_COMMAND_BYTES`.

A force push cannot be told from a fast-forward without the pack, so gitgate does not refuse it; use a GitHub ruleset
("Block force pushes") on the agent namespace for that. GitHub's branch protection and rulesets apply to gitgate's credential
like anyone's, and their refusals reach the caller (and the audit log) through git's own report.

## Per-caller scope

Every `[[caller]]` in the callers file may narrow what it does beyond its modes:

```toml
[[caller]]
name = "agent-7"
secret_sha256 = "..."
repos = ["acme/web", "acme/api-*"]        # owner/repo globs it may reach (replaces the mode's list)
branches = ["agent/{caller}/*"]           # branches it may push in unmanaged mode (replaces GITGATE_UNMANAGED_BRANCHES)
read_only = true                          # fetch only
rate_per_minute = 30                      # replaces GITGATE_RATE_LIMIT
```

## Repository allowlists

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_MANAGED_REPOS` | (any) | `owner/repo` globs managed requests may reach, e.g. `acme/infra,acme/web-*`. |
| `GITGATE_UNMANAGED_REPOS` | (any) | The same for unmanaged requests. |

Matching ignores case. A caller's own `repos` replace its mode's list. A repository outside the list is answered like one that
does not exist (`404`, `not found, or not open to this caller`), for fetches and pushes alike, so names are not revealed.
`GITGATE_OWNERS` still applies first.

## Rate limits

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_RATE_LIMIT` | `0` (off) | Git requests a minute per caller (a token bucket per caller name). A clone or fetch is two requests, a push two. |
| `GITGATE_RATE_BURST` | the rate | How many requests a caller may make back to back before the rate applies. |

A caller over its limit gets `429 Too Many Requests` with `Retry-After` and a line git prints. Each named caller has its own
bucket; all callers admitted by the mode-wide settings share the bucket of `managed` or `unmanaged`. The point is to keep one
runaway agent from spending the shared credential's GitHub rate limit for everyone.

## Branch ownership

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_UNMANAGED_BRANCH_OWNERSHIP` | `false` | An unmanaged push may update only branches its caller created through gitgate. |
| `GITGATE_STATE_DIR` | (none) | Where gitgate keeps state: `ownership.redb`, an embedded ACID store. Required for branch ownership. |

With ownership on, a push that creates a branch claims it for the caller; later pushes to it from another caller are refused
(`unmanaged: <branch> belongs to agent-7 ...`), and so are pushes to existing branches nobody claimed through gitgate, unless
the branch is in the caller's own `{caller}` namespace (which is then claimed). The claims of one push are made together, in
one transaction, **before** the push is forwarded, so two agents racing to create the same branch cannot both pass; a claim is
released again if the upstream does not take the ref, and when the owner deletes the branch (with
`GITGATE_UNMANAGED_ALLOW_DELETES=own`). Run one gitgate process per state directory: the store is locked, so a second process
on the same directory fails at start instead of keeping a diverging ledger. With only a `{caller}` namespace
(`GITGATE_UNMANAGED_BRANCHES=agent/{caller}/*`) you get most of the protection with no state at all; ownership is for callers
that share branch names.

## Report-only rules

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_POLICY_EVALUATE` | (none) | Rules that log and count what they would refuse, without refusing: any of `branches`, `deletes`, `ownership`, `repos`, `read_only`, `rate`, `content`. |

Use it to roll out a rule without breaking running agents: each would-be refusal is a log line (`report-only: ...`), a count
in `gitgate_policy_evaluated_total{rule}`, and, for a push, the ref's `decision: "evaluated"` and `reason` in the audit
record. With ownership in report-only mode, claims are still recorded, so the ledger is ready when the rule is enforced. The
rules of the first release (protected branches, tags, refs outside `refs/heads/`) always enforce.

## Pack content policy

Off by default. The rules above read only a push's commands; this one reads its **pack**, to refuse what the new commits
change: workflows, files outside an agent's scope, commits without a trailer, large files.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_CONTENT_POLICY` | `false` | Check the content of every unmanaged push (managed pushes are never read). |
| `GITGATE_CONTENT_DENY_PATHS` | `.github/workflows/*,.github/actions/*` | Path globs no new commit may add, change or delete. Set it empty for none. |
| `GITGATE_CONTENT_ALLOW_PATHS` | (any) | If set, the only path globs new commits may add, change or delete, e.g. `src/*,tests/*`. |
| `GITGATE_CONTENT_REQUIRE_TRAILER` | (none) | A trailer every new commit must carry: a key (`Signed-off-by`, `Co-authored-by`), or `Key: value-glob` (`Co-authored-by: Claude*`). Keys match without regard to case, as in git. |
| `GITGATE_CONTENT_MAX_BLOB_BYTES` | (none) | The largest file (blob) a push may add. |
| `GITGATE_SPOOL_DIR` | the system temp dir | Where packs are spooled and checked. |
| `GITGATE_SPOOL_MAX_BYTES` | `1073741824` (1 GiB) | The largest pack that is checked; a larger push is refused. |
| `GITGATE_CONTENT_MIRROR_DIR` | `GITGATE_CACHE_DIR`, else `GITGATE_STATE_DIR/mirrors` | Where the bare mirrors live, as `<owner>/<repo>.git` (lower case), the fetch cache's layout. One of the three must be set. |
| `GITGATE_CONTENT_CHECK_TIMEOUT_SECS` | `120` | How long the mirror fetch may take, and then the checks. |
| `GITGATE_CONTENT_MAX_COMMITS` | `10000` | The most new commits one ref may bring. |

Globs are those of the rest of gitgate: `*` matches any run of characters, `/` included, so `.github/workflows/*` is
everything under that directory. Paths are matched as git prints them, from the repository root.

**The trade-off.** Everything else in gitgate streams; with this on, an unmanaged push is held until it is checked. The pack
is written to a file in `GITGATE_SPOOL_DIR` (never to memory: memory stays bounded whatever the push's size), the checks run,
and only then is it sent upstream, from the file, so the upstream sees the push begin only after the whole pack has arrived
and been read. That costs a disk write and a read of each pack, an incremental `git fetch` of the repository per push (run
while the pack arrives), and the checks themselves; the first push to a repository fetches all of it. Managed pushes and
every fetch are unaffected. The spool file and the quarantine are removed when the request is done (after a crash, files
named `gitgate-spool-*` and `gitgate-quarantine-*` may be left in `GITGATE_SPOOL_DIR`).

**Before turning it on**, note what GitHub already does. An unmanaged push's App token never has `workflows` (and a
fine-grained token without the Workflows permission behaves the same), so GitHub itself refuses an unmanaged push that
touches `.github/workflows/`. GitHub push rulesets can restrict file paths, file sizes and extensions per repository or
organization. This policy is for what those do not cover, or for a gitgate in front of several organizations that should
share one rule: `.github/actions/`, a path scope per gitgate, required trailers, and a refusal that says what to do, before
anything reaches GitHub.

### The rules exactly

For each ref an unmanaged push updates (deletes need no check), the **new commits** are those reachable from the ref's new
value and not from any ref the upstream has (heads and tags, as gitgate's mirror fetched them a moment before) nor from any
old value in the push: `git rev-list <new> --not --all <old>...`. What is already upstream, on any branch, is not the push's.
Each new commit is then checked:

- **Changed paths.** A commit with one parent is compared with that parent, a root commit with the empty tree. A **merge**
  counts only the paths whose merged version differs from **every** parent (git's combined diff, `git diff-tree -c`). So
  merging a branch that already changed a workflow passes (the merge takes a version a parent has; that parent's commits
  are either upstream already or new and checked themselves), while a merge resolution that writes a workflow of its own is
  refused. Comparing a merge with its first parent alone would refuse every merge of a base that touched a denied path into
  an agent's branch. Additions, changes and deletes all count; a rename counts as both of its paths.
- A changed path matching `GITGATE_CONTENT_DENY_PATHS` is refused:
  `unmanaged: commit 1a2b3c4 changes .github/workflows/ci.yml; agents may not change .github/workflows/*: drop that change and push again`.
- With `GITGATE_CONTENT_ALLOW_PATHS`, a changed path matching none of it is refused:
  `unmanaged: commit 1a2b3c4 changes docs/x.md, outside the paths agents may change (src/*, tests/*): drop that change and push again`.
- With `GITGATE_CONTENT_REQUIRE_TRAILER`, a commit without a matching trailer (trailers as `git interpret-trailers` reads
  them) is refused:
  ``unmanaged: commit 1a2b3c4 has no Co-authored-by trailer; amend it with `git commit --amend --trailer 'Co-authored-by: ...'` and push again``
  (for a commit below the tip, the message suggests `git rebase --exec` instead).
- With `GITGATE_CONTENT_MAX_BLOB_BYTES`, a blob new to the upstream on that ref that is over the limit is refused:
  `unmanaged: assets/model.bin is 52428800 bytes, over the 10485760-byte limit for one file; drop it from the commits and push again`.
  A large file already upstream is not the push's.

A ref with several problems shows the first and how many more. One refused ref refuses the whole push, as with the other
rules, and the audit record carries each ref's reason.

### How it is checked

gitgate runs the `git` binary, which must be on `PATH` (2.32 or later; gitgate checks at start that it runs). Every git it
runs sees no system or global configuration (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`), never prompts, and is
killed at the time limit.

1. **Spool and fetch, together.** The pack is written to a temporary file while the repository's bare mirror is created if
   need be and fetched (`git fetch --prune +refs/heads/*:refs/heads/* +refs/tags/*:refs/tags/*`) with gitgate's fetch token.
   The token is passed in git's environment (`GIT_CONFIG_COUNT`, `http.extraHeader`): never in a URL, on a command line or
   in the mirror's configuration. Fetches of one mirror are serialised.
2. **Quarantine.** A push's pack is usually *thin* (deltas against objects the client knows the upstream has), and its
   commits' parents are upstream objects it does not carry. So it is indexed with `git index-pack --stdin --fix-thin
   --max-input-size=<GITGATE_SPOOL_MAX_BYTES>` into a temporary object directory that borrows the mirror's objects
   (`GIT_OBJECT_DIRECTORY` plus `GIT_ALTERNATE_OBJECT_DIRECTORIES`, which is how `git receive-pack` quarantines a push
   itself). The mirror never receives the push's objects, so a refused push leaves nothing behind, and the mirror stays a
   plain copy of the upstream that another reader (the fetch cache) can share.
3. **Checks.** `git rev-list` for the new commits, `git diff-tree --stdin -r -c --root` for their paths,
   `git log --format=%(trailers)` for trailers, `git rev-list --objects` and `git cat-file --batch-check` for blob sizes (read
   from object headers).

**Caps.** Disk use per push is at most the pack (`GITGATE_SPOOL_MAX_BYTES`, plus one network read), its index, and the bases
`--fix-thin` copies in from the mirror. index-pack keeps objects compressed, so a pack that inflates to far more than its
size (a decompression bomb) costs no more disk than its own bytes, and `--max-input-size` bounds what index-pack accepts. A
push over the spool cap is read to its end without being kept, then refused:
`unmanaged: the push is over the 1073741824 bytes the content check reads; push fewer or smaller commits at a time, or ask an operator`.
The mirror fetch and the checks each have `GITGATE_CONTENT_CHECK_TIMEOUT_SECS`.

**Fails closed.** With the policy on, a push it could not check is refused, saying why:
`unmanaged: the content check could not run (gitgate could not update its copy of the repository); try again shortly, or ask an operator`
(or: it took too long, git could not read the pack, the push could not be read whole); the details are in gitgate's log.
SHA-256 repositories are not supported yet: their pushes are refused (`the content check does not support SHA-256
repositories yet`).

**Report-only.** With `GITGATE_POLICY_EVALUATE=content` every push is still spooled and checked, and nothing is refused: a
would-be refusal (including a push that could not be checked, or one over the spool cap, whose rest is then streamed on
unread) is logged, counted in `gitgate_policy_evaluated_total{rule="content"}`, and the ref's audit `decision` is
`evaluated` with the reason. Use it to see what the rules would do to running agents first.

## Approve-then-repush holds

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_HOLDS` | `false` | Turn an unmanaged push refused by a holdable rule into a hold an operator can approve. Needs `GITGATE_STATE_DIR`. |
| `GITGATE_HOLD_RULES` | `protected` | The rules whose refusals become holds: any of `protected`, `tags`, `branches`, `deletes`, `refs`, `ownership`, `content`. |

A held push is still refused, but its reason ends with `held for approval as <id>: ask an operator to approve it, then push
the same commit again`. The hold is bound to the exact update (repository, ref, old and new object id, caller), so an
approval cannot be reused for other commits. A **managed** caller lists and approves holds:

```sh
curl -u x:$MANAGED_SECRET https://gate.example/holds                   # open holds, newest first (JSON)
curl -u x:$MANAGED_SECRET -X POST https://gate.example/holds/1a2b3c4d5e6f/approve
```

The agent then re-sends the same push, which passes once (the other rules still apply); the hold is used up when the
upstream accepts the ref. An approval is good for 24 hours. Approvals are audit records (`"kind":"hold_approval"`, with the
approver), and so are the pushes. Holds are kept in `holds.redb` in the state directory (one process per directory).

## The audit log

Every push, accepted or not, produces one JSON record. It goes to the log under the target `gitgate::audit` (so
`GITGATE_LOG=gitgate::audit=info` shows only these), and optionally to a file and a webhook.

| Variable | Meaning |
| --- | --- |
| `GITGATE_AUDIT_FILE` | Append each record as a line (JSON lines). The file is opened in append mode and reopened after an error. |
| `GITGATE_AUDIT_WEBHOOK` | POST each record (`application/json`) to this URL, retried three times with backoff. |
| `GITGATE_AUDIT_WEBHOOK_SECRET` / `_FILE` | Sign each POST: `X-Gitgate-Signature-256: sha256=<HMAC-SHA256 of the body>`, as GitHub signs its webhooks. |

```json
{"time":"2026-11-29T10:04:05.123Z","request_id":"9c2e41f07a1b3d55","caller":"agent-7","ip":"10.0.3.7",
 "mode":"unmanaged","repo":"acme/web","decision":"forwarded","outcome":"partial","status":200,"unpack":"ok",
 "refs":[{"ref":"refs/heads/agent/agent-7/fix","old":"0000...","new":"4b1c...","decision":"forwarded","upstream":"ok"},
         {"ref":"refs/heads/hotfix","old":"9a0e...","new":"4b1c...","decision":"forwarded","upstream":"ng",
          "upstream_reason":"protected branch hook declined"}],
 "bytes_up":18211,"bytes_down":164,"ms":412}
```

- `decision` is gitgate's: `forwarded`, or `refused` before a byte went upstream (then `reason` and each ref's `reason` say
  why).
- `outcome` is what became of the push: `accepted` (every ref `ok`), `partial`, `rejected` (no ref landed, or the pack did not
  unpack), `refused` (by gitgate) or `failed` (no report: the upstream failed, or the caller went away).
- Each ref's `upstream` and `upstream_reason` are read from the upstream's own report-status (plain or side-band) as the
  response streams to the caller: GitHub answers `200` to a push it rejects ref by ref (branch protection, rulesets, push
  protection), so the HTTP status alone does not say whether anything landed.
- Sinks never slow a push: records are queued, and a record a full queue cannot take is dropped and counted in
  `gitgate_audit_dropped_total`.
- A managed push is recorded too. Its commands are read (not checked) on the way through; one gitgate cannot read (a
  compressed or signed push) is forwarded with no per-ref detail.

## The GitHub API leg

An agent that pushes a branch usually wants to open a pull request next. With the API leg on, gitgate also serves a narrow,
policy-checked pass-through of GitHub's REST and GraphQL APIs, so stock `gh` works from a machine whose git goes through
gitgate, with no GitHub token on that machine, as the same caller and in the same mode.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_API_LEG` | `false` | Serve `/api/v3/...` (REST) and `/api/graphql` (GraphQL). Off: those paths are a `404` and nothing new is exposed. |
| `GITGATE_API_GRAPHQL` | from `GITGATE_API` | The upstream GraphQL endpoint: `https://api.github.com/graphql`, or `https://<host>/api/graphql` for GHES. |
| `GITGATE_APP_PERMISSIONS_API_READ` | `{"contents":"read","metadata":"read","pull_requests":"read","issues":"read","checks":"read","statuses":"read","actions":"read"}` | An unmanaged caller's API reads (a GitHub App token pinned to the repository). |
| `GITGATE_APP_PERMISSIONS_API_WRITE` | `{"pull_requests":"write","issues":"write","contents":"read","metadata":"read"}` | An unmanaged caller's allowed writes. gitgate refuses to start if it names `workflows` or `contents: write`. |

### How gh reaches it

`gh` treats any `GH_HOST` other than github.com as GitHub Enterprise Server: REST at `https://<host>/api/v3/`, GraphQL at
`https://<host>/api/graphql`, and the token in `GH_ENTERPRISE_TOKEN`, sent as `Authorization: token <value>`. So, on the agent
machine:

```sh
export GH_HOST=gate.example                 # gitgate's host name; gh only speaks HTTPS to it (TLS proxy or GITGATE_TLS_*)
export GH_ENTERPRISE_TOKEN=<gitgate secret> # the caller's own secret; any value if the caller is admitted by address
export GH_REPO=gate.example/acme/web        # see below
git push origin HEAD:agent/agent-7/fix-dns
gh pr create --head agent/agent-7/fix-dns --base main --title "Fix DNS" --body "..."
```

`gh` finds the repository from the git remotes, but a remote such as `https://gate.example/managed/acme/web` has three path
parts and gh does not read it: set `GH_REPO` (or pass `-R acme/web`), or use mode-less remotes (`https://gate.example/acme/web`,
which take `GITGATE_DEFAULT_MODE`), which gh reads as `acme/web` on `gate.example`. Pass `--head` so gh does not try to push.
Verified with gh 2.106.0: `gh pr create` makes these calls, all served: a `repository(owner:, name:)` query, `GET /meta` (the
GHES version check), `__type` introspection (GHES feature detection), the existing-pull-request query, and the
`createPullRequest` mutation.

### Which mode

An API request has no mode in its URL. It runs in **managed** mode if the caller may use managed mode, unless it sends
`X-Gitgate-Mode: unmanaged`; otherwise in **unmanaged** mode. Callers, repository allowlists (`repos`, `GITGATE_*_REPOS`),
`GITGATE_OWNERS` and rate limits apply as for git. The caller's `Authorization` header is never forwarded; gitgate sends its own
token.

### Unmanaged: what is allowed

Everything not listed is refused with `403` and a JSON `message` saying what is allowed (gh prints it).

| Request | Allowed when | Token |
| --- | --- | --- |
| REST `GET`/`HEAD /repos/<owner>/<repo>/...` | the caller may reach the repository | read, pinned to the repository |
| REST `GET /meta`, `GET /`, `GET /rate_limit` | always | none / metadata only |
| GraphQL queries whose top-level fields are `repository`, `node`, `search`, `viewer`, `rateLimit`, `__typename`, `__schema`, `__type` | every `repository(owner:, name:)` and every `node(id:)` (looked up first) is in a repository the caller may reach, one repository per request | read, pinned to it (none named: metadata only, installation-wide) |
| Create a pull request: GraphQL `createPullRequest(input: $input)`, REST `POST /repos/<o>/<r>/pulls` | **forced to draft**; the head is a branch of the same repository (no forks) that the caller may push under the unmanaged push rules (protected branches, the default branch, `GITGATE_UNMANAGED_BRANCHES` / the caller's `branches`, read-only, and with branch ownership on, owned by the caller) | write, pinned |
| Comment: GraphQL `addComment` (`subjectId` an issue or pull request), REST `POST /repos/<o>/<r>/issues/<n>/comments` | in a repository the caller may reach | write, pinned |
| Edit a pull request: GraphQL `updatePullRequest` (title, body, labels, assignees, milestone, projects), REST `PATCH /repos/<o>/<r>/pulls/<n>` (title and body only) | the pull request's head is a branch of its own repository that the caller may push | write, pinned |
| Reviewers, labels, assignees: GraphQL `requestReviews`, `requestReviewsByLogin`, `addLabelsToLabelable`, `addAssigneesToAssignable`, `replaceActorsForAssignable`; REST `POST .../pulls/<n>/requested_reviewers`, `.../issues/<n>/labels`, `.../issues/<n>/assignees` | on such a pull request | write, pinned |

GraphQL is read with a real parser: fragments are expanded, variables substituted, and every operation in the document must
pass. A write's `input` must be a variable (gitgate rewrites `draft` in the variables); a literal input to
`createPullRequest` is refused. Node ids are looked up with an installation-wide read token and cached for 10 minutes.
Subscriptions are refused. Merging, marking ready for review, approving, closing, workflow runs, contents writes, releases,
and anything outside `/repos/...` are refused: a person does those.

### Managed

Everything is passed through, with the managed push token (`GITGATE_APP_PERMISSIONS_MANAGED`, else
`GITGATE_APP_PERMISSIONS`, else all the App has), pinned to the repository when the request names exactly one (REST path or
GraphQL `repository(...)`), still within the caller's repository allowlist where a request names a repository. Pull requests
are not forced to draft.

### Tokens, logs and audit

- With a GitHub App, every token is minted for the request's purpose: unmanaged reads and writes are pinned to one
  repository and never hold `contents: write` or `workflows`, so even a policy mistake cannot push code. The App needs the
  permissions asked for (at least Pull requests and Issues read/write, Checks, Statuses and Actions read for `gh pr checks`).
- With a personal access token nothing can be narrowed: the API leg then relies on gitgate's allowlist and the token's own
  scopes. Prefer an App.
- A just-minted token GitHub has not caught up with is retried as on the git path (a `401` for any request, a `404` for reads).
- One log line per API request (request id, caller, mode, method, path or GraphQL operations, repository, status);
  `gitgate_api_requests_total{mode,caller,decision}`; and an audit record (`"kind":"api"`) for every write, forwarded or refused.
- Pagination `Link` headers are rewritten to point back at gitgate (`https://<Host>/api/v3/...`); response bodies are passed
  through untouched (their `url` fields still name GitHub).
- Request bodies are read up to 1 MiB; responses stream.

## Reloading

`kill -HUP <pid>` (or `docker kill --signal HUP`, `systemctl reload`) makes gitgate read `.env`, the callers file and the TLS
files again and apply the new settings to every request that arrives from then on; requests already running finish with the
settings they started with. A configuration that does not load (a bad callers file, say) is refused with a log line and the
running one stays. Revoking a caller, adding one, switching unmanaged pushes off (`GITGATE_UNMANAGED_READ_ONLY`), changing
allowlists, policy, rate limits or the API leg all take effect without a restart. The token cache, the metrics, the
rate-limit buckets, the ownership ledger, the fetch cache and the audit queues carry over.

These take a restart (a reload keeps the old value and logs a warning): `GITGATE_LISTEN`, the upstream credential settings
(`GITGATE_TOKEN`, `GITGATE_APP_*`), `GITGATE_UPSTREAM`, `GITGATE_API`,
`GITGATE_STATE_DIR`, `GITGATE_UNMANAGED_BRANCH_OWNERSHIP`, `GITGATE_CACHE_DIR`, `GITGATE_CACHE_MAX_BYTES`, the pack content policy settings, the TLS file paths
(their contents do reload) and the audit sinks.
A token file (`GITGATE_TOKEN_FILE`) is re-read every minute regardless.

The environment wins over `.env`, as at start: a variable set in gitgate's environment is not changed by editing `.env`.

## Git LFS

Repositories that use [Git LFS](https://git-lfs.com) clone and push through gitgate with no setting at all: git-lfs finds its
API at `<remote>.git/info/lfs`, which on a gitgate remote is gitgate. gitgate serves the
[batch API](https://github.com/git-lfs/git-lfs/blob/main/docs/api/batch.md) (`POST .../info/lfs/objects/batch`) and the
[locks API](https://github.com/git-lfs/git-lfs/blob/main/docs/api/locking.md) (`GET` and `POST .../info/lfs/locks`,
`POST .../info/lfs/locks/verify`, `POST .../info/lfs/locks/<id>/unlock`), admitted exactly like git (callers, modes,
repository allowlists, rate limits), and forwards them to `<GITGATE_UPSTREAM>/<owner>/<repo>.git/info/lfs/...` with its
credential (Basic `x-access-token:<token>`). A download batch takes the fetch token; an upload batch and the locks API take
the push token of the request's mode (with a GitHub App: contents write in unmanaged mode). A read-only caller
(`GITGATE_UNMANAGED_READ_ONLY`, per caller `read_only`) may download, list and verify locks, but not upload, lock or unlock.

The batch API's JSON bodies are small: gitgate reads a request (up to 1 MiB) and the upstream's answer (up to 16 MiB) whole.
The objects themselves do not pass through gitgate unless `GITGATE_LFS_PROXY_TRANSFERS` is on: the batch response's
`actions` (`download`, `upload`, `verify`) name GitHub's LFS storage (signed URLs on other hosts, with short-lived
authorization headers of their own), and git-lfs transfers there directly.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_UNMANAGED_LFS_UPLOAD` | `true` | Whether unmanaged callers may upload LFS objects. When `false`, an unmanaged upload batch is answered `403` with a message git-lfs prints (`batch response: gitgate: Git LFS uploads are switched off ...`); downloads still work. |
| `GITGATE_LFS_MAX_OBJECT_BYTES` | (no limit) | The largest object an unmanaged caller may upload, by the size its batch request declares. An object over it is answered in the batch response with that object's error (`422`), which git-lfs prints with the object id: `[<oid>] gitgate: 5000 bytes is over the 4096-byte limit on LFS objects in unmanaged mode ...`. The other objects of the batch go upstream as usual; the push fails all the same, since git-lfs refuses to push a commit whose objects are not all uploaded. |
| `GITGATE_LFS_PROXY_TRANSFERS` | `false` | Stream the object transfers through gitgate too, for clients that can reach only gitgate (see below). |
| `GITGATE_LFS_TRANSFER_BASE_URL` | (from the request) | With proxied transfers, the URL clients reach gitgate at, e.g. `https://gate.example`. Without it, gitgate uses the batch request's `Host`, over `https` when gitgate serves TLS itself or, with `GITGATE_TRUSTED_PROXIES` set, when the proxy says `X-Forwarded-Proto: https`. |

Managed uploads are not held to either limit.

**Proxied transfers.** With `GITGATE_LFS_PROXY_TRANSFERS=true`, gitgate rewrites each action's `href` to
`<base>/lfs-transfer/<id>`, where `<id>` is 128 random bits, and keeps the original URL and headers in memory until the
action expires (its `expires_in`, at most an hour; 15 minutes when the upstream names none). The rewritten action carries
none of the upstream's headers: only the caller's own `Authorization`, if it sent one, so the transfer is admitted as the
same caller. A transfer URL is good only for the caller and mode it was issued to and for its action's method (`GET`
download, `PUT` upload, `POST` verify); an upload must carry a `Content-Length` equal to the size its batch declared, so the
size limit holds for the bytes too. Transfers stream in both directions with no buffering, so object size does not cost
gitgate memory. The map lives in one process: behind a load balancer, pin a client to one gitgate (or leave proxying off).
At most 100 000 transfer URLs are kept at once; past that, a batch is answered `503` until some expire.

**Audit and metrics.** Each upload batch is one audit record next to the push records, told apart by its `kind`:

```json
{"kind":"lfs_batch","time":"2026-11-29T10:04:05.123Z","request_id":"9c2e41f07a1b3d55","caller":"agent-7","ip":"10.0.3.7",
 "mode":"unmanaged","repo":"acme/web","operation":"upload","objects":2,"bytes":5103,"refused":1,"decision":"partial",
 "reason":"gitgate: 5000 bytes is over the 4096-byte limit on LFS objects in unmanaged mode (GITGATE_LFS_MAX_OBJECT_BYTES)",
 "status":200,"ms":38}
```

`decision` is `forwarded`, `partial` (some objects refused, the others forwarded), `refused` (nothing went upstream) or
`failed` (the upstream did not answer, or refused gitgate's credential). Downloads are not recorded; every batch is counted
in `gitgate_lfs_batches_total{mode,operation,decision}`.

## TLS

| Variable | Meaning |
| --- | --- |
| `GITGATE_TLS_CERT_FILE` | A PEM certificate chain (the server's certificate first). With it, gitgate serves only HTTPS on `GITGATE_LISTEN`. |
| `GITGATE_TLS_KEY_FILE` | Its PEM private key (PKCS#8, PKCS#1 or SEC1). Both or neither. |

TLS 1.2 and 1.3 (rustls), HTTP/2 and HTTP/1.1 by ALPN. The files are read again when either changes (checked once a minute)
and on `SIGHUP`, so a renewed certificate is used without a restart; a pair that fails to load (for example half-written)
leaves the previous one in service and is logged. A key that does not belong to the certificate stops gitgate at start.
Clients need to trust the certificate as usual: `git -c http.sslCAInfo=ca.pem`, or the system store.

## Fetch cache

Off unless `GITGATE_CACHE_DIR` is set. With it, gitgate keeps a bare mirror of each repository fetched through it and serves
clones and fetches from that mirror, so a fleet cloning the same repository does not pull it from GitHub every time. Every
request is still authorized and its refs learned upstream; only the pack is local.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_CACHE_DIR` | unset (off) | Where the mirrors live: `<dir>/<owner>/<repo>.git`, lowercased. Created if missing. |
| `GITGATE_CACHE_MAX_BYTES` | unset (no limit) | After a mirror is updated, the least recently used mirrors are removed until the cache is no larger than this. A mirror in use or being updated is skipped. |

How a fetch goes:

- Ref discovery (`GET .../info/refs`) goes upstream as always: it is what authorizes the caller's request with GitHub and
  gives the caller fresh refs. A protocol v2 `command=ls-refs` POST goes upstream too.
- A `git-upload-pack` POST that fetches (protocol v0/v1, or v2 `command=fetch`) is read whole (up to 8 MiB; gzipped bodies,
  which git sends for long negotiations, are inflated). gitgate then asks the upstream, with its own fetch token, for the
  repository's branches and tags (one small v2 `ls-refs`), and checks that every object the caller wants is one of those
  tips (or a tag's target) and every `want-ref` one of those refs. A want the upstream did not just advertise (a deleted
  branch, a pull request ref, a commit asked for by id) goes upstream instead.
- If the mirror's branches and tags differ from what the upstream advertised, gitgate updates it first (`git fetch --prune`
  of `refs/heads/*` and `refs/tags/*`, with the same token). One update runs at a time per repository; requests that arrive
  meanwhile wait for it and are then served from the mirror. The first fetch of a repository creates the mirror.
- The fetch is then answered by `git upload-pack --stateless-rpc` on the mirror, streamed to the caller as git writes it,
  with the caller's `Git-Protocol` (so protocol v2, shallow and `--filter` fetches work).
- Anything that goes wrong (no `git`, a directory that cannot be written, a failed update, a full disk, an upstream answer
  gitgate cannot read) sends the request upstream exactly as without a cache. The first such fallback is logged at `warn`,
  later ones at `debug`; all are counted.

The token reaches git only through its environment (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n`), never a
command line, a URL, a log or the mirror's config. git runs without the system and global git config (no `insteadOf`
rewrites or credential helpers of the host apply). The cache serves every mode and caller from one mirror per repository;
that is safe because a fetch is the same whatever the mode, and only tips the upstream just advertised to gitgate for that
repository are served. Mirrors are ordinary bare repositories: git's own automatic maintenance packs them, and deleting
the directory while gitgate is stopped is always safe.

**The cache needs `git` on `PATH`** (2.29 or newer). The default image is distroless and has none, so with the default image
every fetch falls back to the upstream; build the `cache` target instead (`docker build --target cache -t gitgate .`),
which adds git to a Debian slim image, and mount a volume at the cache directory.

Limits: the mirror holds only branches and tags (a fetch of `refs/pull/*` or of a commit by id goes upstream); each
upload-pack POST costs one small upstream `ls-refs`; and SHA-256 repositories are not mirrored.

## Tuning and logs

| Variable | Default | Meaning |
| --- | --- | --- |
| `GITGATE_USER_AGENT` | a current desktop browser's | Sent upstream when the caller's user agent is not git's own (`git/<version>`); git's own is passed through. |
| `GITGATE_MAX_COMMAND_BYTES` | `1048576` | The most an unmanaged push's command section may be. |
| `GITGATE_UPSTREAM_TIMEOUT_SECS` | `600` | How long to wait for the upstream's response headers. |
| `GITGATE_LOG` | `info` | A `tracing` filter, e.g. `gitgate=debug`. |
| `GITGATE_LOG_FORMAT` | `text` | `text` or `json`. |

gitgate logs one line per git request (request id, caller name and address, mode, owner, repository, service, upstream
status, milliseconds), one per refused caller, one per refused push and one per push the upstream did not fully accept. Each
request carries an id: the caller's `X-Request-Id` when it is plain (letters, digits, `-_.`, at most 64), else a new one; it
is returned in `X-Request-Id` and appears in the log and the audit record. It never logs a credential; at start it shows only the kind of credential in use.

## Endpoints

| Path | Answers |
| --- | --- |
| `GET /<mode>/<owner>/<repo>.git/info/refs?service=git-upload-pack` or `git-receive-pack`, `POST .../git-upload-pack`, `POST .../git-receive-pack` | git. `<mode>/` is optional. Nothing else of GitHub is proxied but Git LFS (below). |
| `POST /<mode>/<owner>/<repo>.git/info/lfs/objects/batch`, `GET`/`POST .../info/lfs/locks`, `POST .../info/lfs/locks/verify`, `POST .../info/lfs/locks/<id>/unlock` | The Git LFS batch and locks APIs, see [Git LFS](#git-lfs). |
| `GET`/`PUT`/`POST /lfs-transfer/<id>` | An LFS object transfer, with `GITGATE_LFS_PROXY_TRANSFERS`. Good only for the caller it was issued to. |
| `GET /healthz` | `200 ok` while the process is up. Open to anyone who can reach the port. |
| `GET /readyz` | `200 ready` when gitgate holds an upstream credential (for the first owner in `GITGATE_OWNERS`; with a GitHub App and no installation id, that is where the installation is looked up), else `503`. |
| `GET /metrics` | Prometheus text, see [Metrics](#metrics). |
| `GET /holds`, `POST /holds/<id>/approve` | With `GITGATE_HOLDS`: open holds and approving one, for managed callers only. |

`/healthz`, `/readyz` and `/metrics` are not admission-checked: keep gitgate off networks you do not trust.

A repository the credential cannot reach is a `404`, or a `403` when GitHub says unauthorized, with a line saying so. GitHub can
refuse an installation token for a few seconds after it is minted; when a ref advertisement (`info/refs`) is refused with
`401`/`404` within 30 seconds of a mint, gitgate asks again after 0.5, 1, 2 and 4 seconds, minting a new token once, before
answering. A genuinely missing repository is therefore reported a few seconds late right after a mint, and never otherwise.

## Metrics

Counters, histograms (buckets from 5 ms to 300 s) and one gauge (label values come from configuration or fixed sets, never from requests, so series stay bounded):

| Metric | Labels | Counts |
| --- | --- | --- |
| `gitgate_requests_total` | `mode`, `caller` | git requests admitted |
| `gitgate_pushes_total` | `mode`, `caller`, `outcome` | pushes: `accepted`, `partial`, `rejected` (by the upstream), `refused` (by gitgate), `failed` |
| `gitgate_ref_updates_total` | `mode`, `outcome` | ref updates: `ok` / `ng` as the upstream reported them, `refused` by gitgate |
| `gitgate_refused_pushes_total` | | pushes gitgate refused |
| `gitgate_refused_callers_total` | `mode` | requests from callers not admitted to the mode (git's first, credential-less request of a secret-admitted caller counts too) |
| `gitgate_upstream_errors_total` | | upstream requests that failed or timed out |
| `gitgate_token_retries_total` | | ref advertisements asked again because a just-minted token was not honoured yet |
| `gitgate_policy_evaluated_total` | `rule` | would-be refusals of rules in report-only mode |
| `gitgate_rate_limited_total` | `caller` | requests refused by the caller's rate limit |
| `gitgate_api_requests_total` | `mode`, `caller`, `decision` | API leg requests: `forwarded`, `refused`, `unknown_caller` |
| `gitgate_request_seconds` (histogram) | `mode`, `service` | git requests, from asking the upstream to the response's last byte; `service` is `advertise_upload_pack`, `advertise_receive_pack`, `upload_pack` or `receive_pack` |
| `gitgate_upstream_seconds` (histogram) | `mode`, `service` | time until the upstream's response headers |
| `gitgate_upstream_responses_total` | `class` | upstream git responses by status class (`2xx`, `4xx`, ...) |
| `gitgate_bytes_total` | `mode`, `direction` | git bytes through gitgate, `up` (to the upstream) and `down` |
| `gitgate_token_mints_total` | `result` | installation tokens minted (`ok`) and mints that failed |
| `gitgate_default_branch_lookups_total` | `cache` | unmanaged pushes' default-branch lookups, `hit` or `miss` |
| `gitgate_github_rate_limit_remaining` (gauge) | `resource` | GitHub's `X-RateLimit-Remaining` in its latest answer to gitgate (`core`, `graphql`, ...) |
| `gitgate_lfs_batches_total` | `mode`, `operation`, `decision` | Git LFS batch requests: `download` or `upload`; `forwarded`, `partial`, `refused` (by gitgate), `failed` |
| `gitgate_lfs_transfers_total` | `action` | LFS transfers streamed through gitgate (`download`, `upload`, `verify`) |
| `gitgate_content_checks_total` | `result` | pack content checks: `passed`, `refused`, `evaluated` (report-only), `too_large`, `unsupported`, `failed` (could not check) |
| `gitgate_content_check_milliseconds_total` | | time spent in content checks (spooling, mirror fetch, checks); divided by the checks, the mean |
| `gitgate_audit_dropped_total` | | audit records a full sink queue could not take |
| `gitgate_cache_requests_total` | `result` | fetches the [fetch cache](#fetch-cache) saw: `hit` (mirror current), `updated` (mirror updated, then served), `fallback` (served upstream) |
| `gitgate_cache_updates_total` | `result` | mirror updates (`git fetch` from the upstream): `ok`, `failed` |
| `gitgate_cache_update_milliseconds_total` | | time spent in mirror updates |
| `gitgate_cache_evictions_total` | | mirrors removed to stay under `GITGATE_CACHE_MAX_BYTES` |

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
