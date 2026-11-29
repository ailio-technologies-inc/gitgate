// Checks site/public before a deploy, with no dependencies:  node site/check.mjs
//  - every local file the pages name exists (src, href, CSS url(), JS imports);
//  - every #anchor the page links to has an element with that id;
//  - the page is indexable and carries its canonical, description, Open Graph and Twitter tags for https://gitgate.ailio.dev;
//  - robots.txt and sitemap.xml name the same origin, and share.jpg is a 1200x630 JPEG;
//  - the CSP in _headers allows exactly the page's inline, executable scripts (one today), and nothing external;
//  - no page carries a style="" attribute or a <style> block (the CSP's style-src is 'self' only).
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ORIGIN = 'https://gitgate.ailio.dev';
const root = join(dirname(fileURLToPath(import.meta.url)), 'public');
const read = (f) => readFileSync(join(root, f), 'utf8');
const html = read('index.html');
const problems = [];
const local = (u) => u && !/^(?:[a-z][a-z0-9+.-]*:|\/\/|#)/i.test(u);
const need = (path, from, base = root) => {
  const clean = decodeURI(path.split(/[?#]/)[0]);
  const target = clean.startsWith('/') ? join(root, clean) : join(base, clean);
  if (clean && !existsSync(target)) problems.push(`${from} names ${path}, which is not in site/public`);
};

// Pages: attributes.
for (const page of ['index.html', '404.html']) {
  const text = read(page);
  for (const [, u] of text.matchAll(/\s(?:src|href)="([^"]+)"/g)) if (local(u)) need(u, page);
}
// Anchors on the page.
const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
for (const [, id] of html.matchAll(/\shref="#([^"]+)"/g)) if (!ids.has(id)) problems.push(`index.html links to #${id}, which has no element`);
// Landmarks and basics.
const meta = (attr, name) => html.match(new RegExp(`<meta\\s+${attr}="${name}"\\s+content="([^"]*)"`, 'i'))?.[1];
const title = html.match(/<title>([^<]+)<\/title>/)?.[1];
if (!title || title.length > 90) problems.push('index.html needs a <title> of at most 90 characters');
if ((meta('name', 'description') ?? '').length < 50) problems.push('index.html needs a meta description');
if (!html.includes(`<link rel="canonical" href="${ORIGIN}/">`)) problems.push(`index.html needs <link rel="canonical" href="${ORIGIN}/">`);
if (/noindex/i.test(meta('name', 'robots') ?? '')) problems.push('index.html must be indexable (meta robots says noindex)');
if (!/<html lang="/.test(html)) problems.push('index.html needs <html lang>');
if ((html.match(/<h1[\s>]/g) ?? []).length !== 1) problems.push('index.html needs exactly one <h1>');
for (const p of ['og:title', 'og:description', 'og:type', 'og:url', 'og:image']) if (!meta('property', p)) problems.push(`index.html needs <meta property="${p}">`);
for (const p of ['twitter:card', 'twitter:image']) if (!meta('name', p)) problems.push(`index.html needs <meta name="${p}">`);
if (meta('property', 'og:url') !== `${ORIGIN}/`) problems.push(`og:url must be ${ORIGIN}/`);
if (meta('property', 'og:image') !== `${ORIGIN}/share.jpg`) problems.push(`og:image must be ${ORIGIN}/share.jpg`);
for (const [, j] of html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) {
  try { JSON.parse(j); } catch (e) { problems.push(`the JSON-LD block is not valid JSON: ${e.message}`); }
}
for (const [tag] of html.matchAll(/<img\b[^>]*>/g)) if (!/\balt=/.test(tag)) problems.push(`an <img> has no alt attribute: ${tag.slice(0, 60)}`);
// share.jpg: a baseline or progressive JPEG whose frame header says 1200x630.
const jpg = readFileSync(join(root, 'share.jpg'));
let size = null;
for (let i = 2; jpg[0] === 0xff && jpg[1] === 0xd8 && i + 9 < jpg.length && jpg[i] === 0xff; i += 2 + jpg.readUInt16BE(i + 2)) {
  if (jpg[i + 1] >= 0xc0 && jpg[i + 1] <= 0xc2) { size = [jpg.readUInt16BE(i + 7), jpg.readUInt16BE(i + 5)]; break; }
}
if (!size || size[0] !== 1200 || size[1] !== 630) problems.push('share.jpg must be a 1200x630 JPEG');
for (const page of ['index.html', '404.html']) {
  if (/<style[\s>]|\sstyle="/.test(read(page))) problems.push(`${page} has inline CSS, which the CSP blocks; put it in css/page.css`);
}
if (!read('robots.txt').includes(`Sitemap: ${ORIGIN}/sitemap.xml`)) problems.push(`robots.txt must name ${ORIGIN}/sitemap.xml`);
if (!read('sitemap.xml').includes(`<loc>${ORIGIN}/</loc>`)) problems.push(`sitemap.xml must list ${ORIGIN}/`);
if (/Disallow:\s*\//.test(read('robots.txt'))) problems.push('robots.txt must not disallow the site');

// Every CSS and JS file under public: its relative url()s and static imports.
const walk = (d) => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]));
for (const file of walk(root).filter((f) => /\.(?:css|js)$/.test(f))) {
  const text = readFileSync(file, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
  for (const [, u] of text.matchAll(/url\(\s*['"]?([^'")]+)/g)) {
    // url(%23id) is a fragment inside a data: SVG (the design kit's), not a file
    if (local(u) && !u.startsWith('data:') && !/^%23/i.test(u) && !existsSync(join(dirname(file), u.split(/[?#]/)[0]))) problems.push(`${relative(root, file)} names ${u}, which is missing`);
  }
  if (/\.js$/.test(file) && /\b(?:fetch|XMLHttpRequest)\(\s*['"]https?:/.test(text)) problems.push(`${relative(root, file)} makes a cross-origin request; the CSP forbids it`);
}
// No external scripts, styles or fonts.
for (const m of html.matchAll(/<script\b[^>]*\ssrc="((?:https?:)?\/\/[^"]+)"/g)) problems.push(`index.html loads an external script: ${m[1]}`);
for (const m of html.matchAll(/<link\b[^>]*rel="stylesheet"[^>]*href="((?:https?:)?\/\/[^"]+)"/g)) problems.push(`index.html loads an external stylesheet: ${m[1]}`);

// The CSP's script hashes are the page's inline, executable scripts, no more and no fewer.
const headers = read('_headers');
const inline = [...html.matchAll(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/g)]
  .filter(([, attrs = '']) => !/\bsrc=/.test(attrs) && !/type="application\/(?:ld\+)?json"/.test(attrs))
  .map(([, , body]) => `'sha256-${createHash('sha256').update(body).digest('base64')}'`)
  .sort();
const csp = headers.match(/^\s+Content-Security-Policy:\s*(.+)$/m)?.[1] ?? '';
if (!csp) problems.push('_headers has no Content-Security-Policy');
const listed = (csp.match(/script-src ([^;]+)/)?.[1] ?? '').split(/\s+/).filter((s) => s.startsWith("'sha256-")).sort();
if (inline.join(' ') !== listed.join(' ')) {
  problems.push(`_headers script-src hashes do not match index.html's inline scripts. Use:\n  ${inline.join(' ') || '(none)'}`);
}
if (/script-src[^;]*'unsafe-inline'/.test(csp)) problems.push("the CSP's script-src must not allow 'unsafe-inline'");

if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`site/public ok: every named file and anchor exists, SEO tags are in place, ${inline.length} inline script hashes match`);
