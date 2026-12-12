# site/: https://gitgate.ailio.dev

The landing page: hand-written static HTML on the shared ailio.dev template (the same kit as https://ailio.dev), no build
step. Files in `public/`, served by the
Cloudflare Pages project `gitgate-site`.

## Update it

1. Edit `public/` (the page is `public/index.html`). `public/assets/` is the design kit, copied unchanged from the template: do
   not edit it. The page's own CSS is `public/css/page.css` (the template's page styles plus a few gitgate lines at the end);
   the fonts are self-hosted in `public/fonts/`, since the CSP allows no other origin.
2. `node site/check.mjs`: every file and `#anchor` the page names exists, the SEO tags (canonical, description, Open Graph,
   Twitter, JSON-LD) are in place for https://gitgate.ailio.dev, `share.jpg` is 1200x630, no page has inline CSS, and the
   CSP in `public/_headers` allows exactly the page's inline scripts (one: the hero entrance). It prints the hashes to use
   if they change.
3. Preview: `python3 -m http.server 8791 --bind 127.0.0.1 --directory site/public`, then http://127.0.0.1:8791/.
4. Merge to main. `.github/workflows/site.yml` runs the check on pull requests and, on every push to main that touches
   `site/`, `wrangler pages deploy`.

The terminals on the page are real output, trimmed to fit: git through gitgate in front of a local `git http-backend`, and
`install.sh`. If gitgate's messages change, re-capture them rather than editing the text. The pictures are a screenshot of
the GitHub repository, one of the v0.1.0 release page, and `docs/assets/hero-light.svg`; `share.jpg` is the hero screen.

## Motion

The hero enters once on load and the kit's hover layer runs; both are off with `prefers-reduced-motion`, and without
JavaScript everything shows at once.

## Setting it up (once, by the owner)

1. Create a Cloudflare Pages project named `gitgate-site` (direct upload), and add the custom domain `gitgate.ailio.dev`
   (a proxied CNAME to `gitgate-site.pages.dev`).
2. Create a token that holds Pages Write only, and set two secrets on the Actions environment `site` (which only `main` may
   deploy from): `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_PAGES_TOKEN`. Pull requests run the check and never see them.
3. `public/_headers` sends a CSP, `nosniff`, `X-Frame-Options: DENY`, a referrer and a permissions policy, and
   `X-Robots-Tag: noindex` on the `*.pages.dev` names only. HSTS is the zone's. Make sure no zone rule adds `noindex` to
   gitgate.ailio.dev: it is meant to be indexed.

A manual deploy: `npx wrangler@4.162.0 pages deploy site/public --project-name gitgate-site --branch main`.
