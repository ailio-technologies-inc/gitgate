# Contributing to gitgate

Bug reports, fixes and small features are welcome. For anything larger, open an issue first so we can agree on the shape.

## Set up

```sh
mise install          # the Rust toolchain from mise.toml (or any current stable Rust with rustfmt and clippy)
mise run check        # cargo fmt --check, cargo clippy -D warnings, cargo test: what CI runs
```

`cargo test` runs the unit tests and an end-to-end suite that pushes with real `git` through gitgate to a local
`git http-backend`, so `git` must be installed. The clone benchmark is ignored by default:
`cargo test --release --test git bench -- --ignored --nocapture`.

## Changes

- Keep a change to one thing, with a test: a policy decision belongs in `src/pkt.rs` (with a unit test), a request-path change
  in `src/proxy.rs` (with an end-to-end test in `tests/git.rs`).
- A new setting is an environment variable read in `src/config.rs`, listed in `.env.example` and in
  [docs/configuration.md](docs/configuration.md).
- gitgate never logs, echoes or stores a credential. Keep it that way, in log lines and in error messages too.
- Add a line to the newest section of [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.
- Commits: a short imperative subject saying what changed and why it matters.

## The site

The landing page is plain static files in `site/public/`; there is no build step. `node site/check.mjs` checks it, and
[site/README.md](site/README.md) says how to preview it.

## License

By contributing you agree that your work is licensed under the project's terms: MIT or Apache-2.0, at the user's option.
