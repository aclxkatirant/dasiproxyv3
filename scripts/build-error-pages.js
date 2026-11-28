#!/usr/bin/env node
'use strict';

// Generates staticPages/<code>.html: the error pages dasiiproxy serves for
// any site. Design: dark canvas, dot grid, soft green glow, a status line
// with a pulsing dot, the code as a large numeral, a short headline and
// sentence, two actions and the request ID. Pages are self-contained
// (inline CSS, no scripts, no external requests) and English by default;
// the text lives in this file, not in locales/ (visitors of proxied sites
// are not dashboard users).
//
// Run after editing: node scripts/build-error-pages.js
// Template variables filled at request time: {{requestId}} {{host}} {{time}}

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

const COMMON = { home: 'Go to homepage', retry: 'Try again', requestId: 'Request ID', footer: 'Protected by dasiiproxy' };

const PAGES = {
    400: { title: 'Bad request', headline: 'This request could not be understood.', body: 'The request looks incomplete or malformed. Reloading the page usually fixes it.' },
    401: { title: 'Sign-in required', headline: 'You need to sign in to view this page.', body: 'Your session may have ended. Sign in and try again.' },
    403: { title: 'Access denied', headline: 'This request was not allowed.', body: 'Security checks stopped this request. If you think this is a mistake, send the request ID below to the site owner.' },
    404: { title: 'Page not found', headline: 'This page does not exist.', body: 'The address may be mistyped, or the page has moved.' },
    405: { title: 'Method not allowed', headline: 'This action is not allowed here.', body: 'The page does not accept this kind of request.' },
    413: { title: 'Request too large', headline: 'The upload is too large.', body: 'Try a smaller file or send less data at once.' },
    414: { title: 'Address too long', headline: 'The address is too long.', body: 'Shorten the link and try again.' },
    429: { title: 'Too many requests', headline: 'Slow down a little.', body: 'Too many requests came from your connection. Wait a moment, then try again.' },
    500: { title: 'Server error', headline: 'Something went wrong on our side.', body: 'The error has been noted. Please try again in a moment.' },
    502: { title: 'Bad gateway', headline: 'The site is not responding.', body: 'The server behind this site could not be reached. Please try again shortly.' },
    503: { title: 'Temporarily unavailable', headline: 'We will be right back.', body: 'The site is under maintenance or busy. Please try again in a few minutes.' },
    504: { title: 'Gateway timeout', headline: 'The site took too long to answer.', body: 'The server behind this site did not respond in time. Please try again.' },
    505: { title: 'HTTP version not supported', headline: 'This HTTP version is not supported.', body: 'Your browser or client used a protocol version this server does not accept.' },
};

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const CSS = `
:root{--canvas:#08090a;--heading:#f7f8f8;--body:#d0d6e0;--muted:#8a8f98;--faint:#62666d;--button:#e5e5e6;--line:#23252a;color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--canvas);color:var(--heading);font:400 15px/1.6 Inter,-apple-system,system-ui,"Segoe UI",Roboto,sans-serif;letter-spacing:-.011em;-webkit-font-smoothing:antialiased;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;pointer-events:none;background:radial-gradient(closest-side,rgba(76,183,130,.10),transparent) 50% 38%/900px 620px no-repeat,radial-gradient(rgba(255,255,255,.13) 1px,transparent 1.2px) 0 0/24px 24px;-webkit-mask-image:radial-gradient(ellipse at 50% 40%,#000,transparent 72%);mask-image:radial-gradient(ellipse at 50% 40%,#000,transparent 72%)}
main{position:relative;flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:56px 16px 40px;animation:up .7s cubic-bezier(.16,1,.3,1) both}
.status{display:inline-flex;align-items:center;gap:10px;font-size:12px;font-weight:510;letter-spacing:.06em;color:var(--muted)}
.status i{width:7px;height:7px;border-radius:50%;background:var(--dot);animation:pulse 2.4s ease-out infinite}
.code{margin:20px 0 4px;font-size:clamp(96px,22vw,200px);line-height:1;font-weight:600;letter-spacing:-.06em;background:linear-gradient(180deg,#fff 30%,rgba(255,255,255,.35));-webkit-background-clip:text;background-clip:text;color:transparent}
h1{margin:12px 0 0;max-width:760px;font-size:clamp(26px,4.5vw,40px);line-height:1.1;font-weight:510;letter-spacing:-.022em}
p.lead{margin:16px 0 0;max-width:580px;font-size:clamp(16px,2vw,18px);line-height:1.55;color:var(--body)}
.actions{display:flex;gap:12px;flex-wrap:wrap;justify-content:center;margin-top:32px}
.btn{display:inline-flex;align-items:center;min-height:44px;padding:0 20px;border-radius:9999px;font-weight:510;font-size:15px;text-decoration:none;transition:background-color .16s}
.btn:focus-visible{outline:1px solid var(--heading);outline-offset:2px}
.primary{background:var(--button);color:var(--canvas)}.primary:hover{background:#fff}
.secondary{background:rgba(255,255,255,.05);color:var(--heading);box-shadow:inset 0 0 0 1px rgba(255,255,255,.08)}.secondary:hover{background:#191a1b}
.meta{margin-top:40px;font-size:13px;color:var(--muted)}
.meta code{font:inherit;color:var(--body);overflow-wrap:anywhere}
footer{position:relative;padding:24px 16px;border-top:1px solid var(--line);text-align:center;font-size:13px;color:var(--faint)}
@keyframes up{from{opacity:0;transform:translateY(16px)}}
@keyframes pulse{0%{box-shadow:0 0 0 0 var(--ring)}70%,100%{box-shadow:0 0 0 7px transparent}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
`.trim();

function page(code) {
    const c = PAGES[code];
    // Server faults get a red dot; client-side and planned states amber.
    const serverFault = code >= 500 && code !== 503;
    const dot = serverFault ? '--dot:#e5645f;--ring:rgba(229,100,95,.55)' : '--dot:#e2a33b;--ring:rgba(226,163,59,.5)';
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${code} · ${esc(c.title)}</title>
<style>${CSS}</style>
</head>
<body style="${dot}">
<main>
<div class="status"><i></i><span>ERROR ${code} · ${esc(c.title.toUpperCase())}</span></div>
<div class="code" aria-hidden="true">${code}</div>
<h1>${esc(c.headline)}</h1>
<p class="lead">${esc(c.body)}</p>
<div class="actions"><a class="btn primary" href="/">${esc(COMMON.home)}</a><a class="btn secondary" href="">${esc(COMMON.retry)}</a></div>
<p class="meta">${esc(COMMON.requestId)} <code>{{requestId}}</code> · {{host}} · {{time}}</p>
</main>
<footer>${esc(COMMON.footer)}</footer>
</body>
</html>
`;
}

for (const code of Object.keys(PAGES).map(Number)) fs.writeFileSync(path.join(ROOT, 'staticPages', `${code}.html`), page(code));
process.stdout.write(`wrote ${Object.keys(PAGES).length} error pages\n`);
