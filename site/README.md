# site/: https://gitgate.ailio.dev

The landing page: hand-written static HTML, CSS and one small JS file, no build step. Files in `public/`, served by the
Cloudflare Pages project `gitgate-site`.

## Update it

1. Edit `public/` (the page is `public/index.html`; it loads only files under `public/assets/`).
2. `node site/check.mjs`: every file and `#anchor` the page names exists, the SEO tags (canonical, description, Open Graph,
   Twitter, JSON-LD) are in place for https://gitgate.ailio.dev, `share.png` is 1200x630, and the CSP in `public/_headers`
   allows exactly the page's inline scripts (there are none: `script-src 'self'`). It prints the hashes to use if you add one.
3. Preview: `python3 -m http.server 8791 --bind 127.0.0.1 --directory site/public`, then http://127.0.0.1:8791/.
4. Merge to main. `.github/workflows/site.yml` runs the check on pull requests and, on every push to main that touches
   `site/`, `wrangler pages deploy`.

The terminals on the page are real output: git and curl against gitgate in front of a local `git http-backend`. If gitgate's
messages change, re-capture them rather than editing the text.

## Themes and motion

Light and dark follow the system; the header button overrides and remembers the choice (`localStorage`, optional). Motion
(a hero entrance, the terminal replay, cards dealt on scroll) is off with `prefers-reduced-motion`, and without JavaScript
everything is simply there.

## Setting it up (once, by the owner)

1. Create a Cloudflare Pages project named `gitgate-site` (direct upload), and add the custom domain `gitgate.ailio.dev`
   (a proxied CNAME to `gitgate-site.pages.dev`).
2. Create a token that holds Pages Write only, and set two secrets on the Actions environment `site` (which only `main` may
   deploy from): `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_PAGES_TOKEN`. Pull requests run the check and never see them.
3. `public/_headers` sends a CSP, `nosniff`, `X-Frame-Options: DENY`, a referrer and a permissions policy, and
   `X-Robots-Tag: noindex` on the `*.pages.dev` names only. HSTS is the zone's. Make sure no zone rule adds `noindex` to
   gitgate.ailio.dev: it is meant to be indexed.

A manual deploy: `npx wrangler@4.162.0 pages deploy site/public --project-name gitgate-site --branch main`.
