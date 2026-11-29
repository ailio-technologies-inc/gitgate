#!/bin/sh
# Build site/public/llms-full.txt: the site's llms.txt, then the README and every docs/*.md, so agents
# can read the whole project in one file. Run before each deploy (and commit the result); `--check`
# exits 1 when the committed file is stale.
set -eu
cd "$(dirname "$0")/.."
out=site/public/llms-full.txt
tmp=$(mktemp)
{
  cat site/public/llms.txt
  for f in README.md docs/*.md; do
    [ -f "$f" ] || continue
    printf '\n\n---\n\n<!-- %s -->\n\n' "$f"
    # drop the README's centred HTML header (logo, badges, screenshots): it carries no text an agent needs
    sed -e '/^<p align="center"><img /d' -e '/^<img /d' "$f"
  done
} > "$tmp"
if [ "${1:-}" = "--check" ]; then
  cmp -s "$tmp" "$out" || { echo "llms-full.txt is stale: run site/llms-full.sh" >&2; rm -f "$tmp"; exit 1; }
  rm -f "$tmp"
else
  mv "$tmp" "$out"
fi
