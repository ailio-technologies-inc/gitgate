#!/bin/sh
# Install gitgate from the latest GitHub release:
#   curl -fsSL https://raw.githubusercontent.com/ailio-technologies-inc/gitgate/main/install.sh | sh
#
# Checks the archive's SHA-256 against the release's SHA256SUMS, and, when `minisign` is installed, SHA256SUMS's
# signature against the release key below. Without minisign it says so and
# checks the SHA-256 only.
#
# Settings: GITGATE_VERSION (e.g. 0.2.0; default the latest release), GITGATE_INSTALL_DIR (default ~/.local/bin),
# GITGATE_GITHUB_TOKEN (optional, only to raise the API rate limit).
set -eu

REPO="ailio-technologies-inc/gitgate"
# TODO(owner): replace with the minisign public key that signs gitgate releases (the line starting "RW" in the .pub file),
# and put the same key in docs/releases.md. Until then this script refuses to install: nothing is signed yet.
PUBLIC_KEY="RW_REPLACE_WITH_GITGATE_MINISIGN_PUBLIC_KEY"
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
DIR="${GITGATE_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*" >&2; }
die() { say "gitgate install: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "needs $1"; }

need curl
need tar
need uname

case "$(uname -s)" in
  Linux) os=unknown-linux-musl ;;
  Darwin) os=apple-darwin ;;
  *) die "no release build for $(uname -s); build from source: cargo install --git https://github.com/$REPO" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) die "no release build for $(uname -m); build from source: cargo install --git https://github.com/$REPO" ;;
esac
# A Rosetta shell on Apple silicon reports x86_64; take the native build.
if [ "$os" = apple-darwin ] && [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
  arch=aarch64
fi
target="$arch-$os"
asset="gitgate-$target.tar.gz"

if [ -n "${GITGATE_VERSION:-}" ]; then
  tag="v${GITGATE_VERSION#v}"
else
  api="https://api.github.com/repos/$REPO/releases/latest"
  if [ -n "${GITGATE_GITHUB_TOKEN:-}" ]; then
    json="$(curl -fsSL -A "$UA" -H "Accept: application/vnd.github+json" -H "Authorization: Bearer $GITGATE_GITHUB_TOKEN" "$api")"
  else
    json="$(curl -fsSL -A "$UA" -H "Accept: application/vnd.github+json" "$api")"
  fi || die "could not read the latest release from $api"
  tag="$(printf '%s' "$json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  [ -n "$tag" ] || die "no tag_name in $api"
fi

case "$PUBLIC_KEY" in RW_REPLACE*) die "this script has no release public key yet (see TODO(owner) at the top); build from source: cargo install --locked --git https://github.com/$REPO" ;; esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM
base="https://github.com/$REPO/releases/download/$tag"
say "downloading gitgate $tag for $target"
for f in "$asset" SHA256SUMS SHA256SUMS.minisig; do
  curl -fsSL -A "$UA" -o "$tmp/$f" "$base/$f" || die "could not download $base/$f"
done

if command -v minisign >/dev/null 2>&1; then
  out="$(minisign -Vm "$tmp/SHA256SUMS" -P "$PUBLIC_KEY")" || die "SHA256SUMS: bad signature, refusing to install"
  printf '%s\n' "$out" | grep -qx "Trusted comment: gitgate $tag SHA256SUMS" \
    || die "SHA256SUMS was signed for another release, refusing to install"
  say "signature: verified with minisign"
else
  say "signature: NOT verified (minisign is not installed); checking the SHA-256 only"
fi

want="$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")"
[ -n "$want" ] || die "SHA256SUMS does not list $asset"
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$tmp/$asset" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  got="$(shasum -a 256 "$tmp/$asset" | awk '{ print $1 }')"
else
  die "needs sha256sum or shasum"
fi
[ "$got" = "$want" ] || die "$asset: SHA-256 $got does not match SHA256SUMS ($want), refusing to install"
say "checksum: verified"

tar -xzf "$tmp/$asset" -C "$tmp"
bin="$tmp/gitgate-$target/gitgate"
[ -f "$bin" ] || die "the archive holds no gitgate binary"
chmod 755 "$bin"
"$bin" --version >/dev/null 2>&1 || die "the downloaded binary does not run on this machine"

mkdir -p "$DIR"
cp "$bin" "$DIR/.gitgate.new.$$"
mv -f "$DIR/.gitgate.new.$$" "$DIR/gitgate"
say "installed $("$DIR/gitgate" --version) to $DIR/gitgate"

case ":$PATH:" in
  *":$DIR:"*) ;;
  *) say "" && say "$DIR is not on your PATH; add it, e.g.: echo 'export PATH=\"$DIR:\$PATH\"' >> ~/.profile" ;;
esac
say ""
say "Next steps:"
say "  curl -fsSLO https://raw.githubusercontent.com/$REPO/main/.env.example && mv .env.example .env"
say "  \$EDITOR .env   # a credential, and who may use each mode (docs/configuration.md)"
say "  gitgate         # reads .env from the working directory"
