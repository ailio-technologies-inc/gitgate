# Security

gitgate holds a credential that can write to your repositories.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting: on the repository's **Security** tab, choose
**Report a vulnerability**. Say what you found, the version or commit, and how to reproduce it. You will get an answer, and
a fix or a plan, as soon as we can manage; please give us a reasonable time to ship a fix before disclosing.

## What is in scope

- A way for a caller to use a mode it was not admitted to (managed from an unmanaged caller, or any caller from outside
  `GITGATE_*_FROM` or without the secret).
- An unmanaged push that gets past the policy: a protected branch, a tag, a ref outside `refs/heads/`.
- gitgate leaking its upstream credential: in a response, a log line, a metric or an error.
- Request smuggling or path tricks that reach anything gitgate does not serve (see Endpoints in
  [docs/configuration.md](docs/configuration.md#endpoints)).

## What is not

- What the upstream credential itself may do. gitgate cannot grant more than its token or GitHub App has, and does not
  replace GitHub's branch protection; see "Limits" in the README.
- A deployment with no admitted callers, or with the listener open to a network you did not mean to trust. gitgate has no login
  of its own and is meant to run on a private network, behind a TLS proxy, or with its own certificate.
- Denial of service by a caller you admitted.

Only the latest release is supported.
