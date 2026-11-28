#!/usr/bin/env node
'use strict';

// Generates staticPages/<code>.html from locales/tr.json (all visitor-facing
// text) and the Nightgauge error-page recipe (design: errors.md): a status
// line with a pulsing dot, the code as a halftone numeral, a calm headline,
// one or two sentences, actions, the request ID, and a quiet background
// (dot grid, radar rings, green glow). Pages are self-contained (inline CSS,
// no scripts, no external requests) because they are served for any site.
//
// Run after editing the texts: node scripts/build-error-pages.js
// Template variables filled at request time: {{requestId}} {{host}} {{time}}

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const dict = JSON.parse(fs.readFileSync(path.join(ROOT, 'locales', 'tr.json'), 'utf8'));
const texts = dict.errorPages;
const CODES = [400, 401, 403, 404, 405, 413, 414, 429, 500, 502, 503, 504, 505];

// 5x7 bitmap digits for the halftone numeral.
const DIGITS = {
    0: ['01110', '10001', '10011', '10101', '11001', '10001', '01110'],
    1: ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
    2: ['01110', '10001', '00001', '00010', '00100', '01000', '11111'],
    3: ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
    4: ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
    5: ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
    6: ['00110', '01000', '10000', '11110', '10001', '10001', '01110'],
    7: ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
    8: ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
    9: ['01110', '10001', '10001', '01111', '00001', '00010', '01100'],
};

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// Each lit pixel becomes a 3x3 cluster of dots on an 8px grid; unlit pixels
// next to lit ones get faint small dots, which gives the halftone falloff.
// Dots are split into four groups that twinkle on different loops.
function halftone(code) {
    const digits = String(code).split('').map((d) => DIGITS[d]);
    const CELL = 24;
    const GAP = 1; // pixels between digits
    const cols = digits.length * 5 + (digits.length - 1) * GAP;
    const lit = (x, y) => {
        if (y < 0 || y > 6 || x < 0 || x >= cols) return false;
        const di = Math.floor(x / (5 + GAP));
        const dx = x % (5 + GAP);
        return dx < 5 && digits[di][y][dx] === '1';
    };
    const groups = [[], [], [], []];
    let seed = code;
    const rand = () => ((seed = (seed * 9301 + 49297) % 233280) / 233280);
    for (let y = 0; y < 7; y++) {
        for (let x = 0; x < cols; x++) {
            const on = lit(x, y);
            const near = !on && [[1, 0], [-1, 0], [0, 1], [0, -1]].some(([a, b]) => lit(x + a, y + b));
            if (!on && !near) continue;
            for (let j = 0; j < 3; j++) {
                for (let i = 0; i < 3; i++) {
                    const cx = x * CELL + 4 + i * 8;
                    const cy = y * CELL + 4 + j * 8;
                    const r = on ? 2.6 + rand() * 0.9 : 0.6 + rand() * 0.6;
                    groups[Math.floor(rand() * 4)].push(`<circle cx="${cx}" cy="${cy}" r="${r.toFixed(2)}"/>`);
                }
            }
        }
    }
    const w = cols * CELL;
    const h = 7 * CELL;
    const body = groups.map((g, i) => `<g class="g${i}">${g.join('')}</g>`).join('');
    return `<svg class="numeral" viewBox="0 0 ${w} ${h}" role="img" aria-label="${code}">${body}</svg>`;
}

const CSS = `
:root{--canvas:#08090a;--panel:#0f1011;--heading:#f7f8f8;--body:#d0d6e0;--muted:#8a8f98;--faint:#62666d;--button:#e5e5e6;--alert:#e5645f;--warn:#e2a33b;--glow:rgba(76,183,130,.10);color-scheme:dark}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{background:var(--canvas);color:var(--heading);font:400 15px/1.6 Inter,"Inter Variable","SF Pro Display",-apple-system,system-ui,"Segoe UI",Roboto,sans-serif;letter-spacing:-.011em;-webkit-font-smoothing:antialiased;display:flex;flex-direction:column;min-height:100vh;overflow-x:hidden}
.bg{position:fixed;inset:0;pointer-events:none;overflow:hidden}
.dots{position:absolute;inset:0;background-image:radial-gradient(rgba(255,255,255,.13) 1px,transparent 1.2px);background-size:24px 24px;opacity:.6;-webkit-mask-image:radial-gradient(ellipse at 50% 40%,#000,transparent 70%);mask-image:radial-gradient(ellipse at 50% 40%,#000,transparent 70%)}
.glow{position:absolute;left:50%;top:38%;width:900px;height:620px;transform:translate(-50%,-50%);background:radial-gradient(closest-side,var(--glow),transparent)}
.rings{position:absolute;left:50%;top:38%;width:820px;height:820px;transform:translate(-50%,-50%);opacity:.14;animation:spin 240s linear infinite}
main{position:relative;flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:56px 16px 40px}
.status{display:inline-flex;align-items:center;gap:10px;font:510 12px/1.4 inherit;font-size:12px;font-weight:510;letter-spacing:.04em;color:var(--muted);animation:up .7s cubic-bezier(.16,1,.3,1) .35s both}
.status i{width:7px;height:7px;border-radius:50%;background:var(--dot);animation:pulse 2.4s ease-out 1s infinite}
.numeral{display:block;width:min(760px,92vw);height:auto;margin:28px 0 12px;fill:var(--heading);animation:blur 1.1s cubic-bezier(.16,1,.3,1) both,float 8s ease-in-out 1.2s infinite}
.numeral .g0{animation:tw 5s ease-in-out infinite}.numeral .g1{animation:tw 6.5s ease-in-out -2s infinite}.numeral .g2{animation:tw 7.5s ease-in-out -4s infinite}.numeral .g3{animation:tw 4.5s ease-in-out -1s infinite}
h1{margin:12px 0 0;max-width:820px;font-size:clamp(30px,5vw,48px);line-height:1.05;font-weight:510;letter-spacing:-.022em;animation:up .7s cubic-bezier(.16,1,.3,1) .45s both}
p.lead{margin:18px 0 0;max-width:620px;font-size:clamp(16px,2.2vw,20px);line-height:1.5;color:var(--body);animation:up .7s cubic-bezier(.16,1,.3,1) .55s both}
.actions{display:flex;gap:12px;flex-wrap:wrap;justify-content:center;margin-top:32px;animation:up .7s cubic-bezier(.16,1,.3,1) .65s both}
.btn{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:0 20px;border-radius:9999px;font-weight:510;font-size:16px;text-decoration:none;transition:background-color .16s}
.btn:focus-visible{outline:1px solid var(--heading);outline-offset:2px}
.primary{background:var(--button);color:var(--canvas)}.primary:hover{background:#fff}
.secondary{background:rgba(255,255,255,.05);color:var(--heading);box-shadow:rgba(255,255,255,.03) 0 0 0 1px inset,rgba(0,0,0,.6) 0 0 0 1px}.secondary:hover{background:#191a1b}
.meta{margin-top:40px;font-size:13px;color:var(--muted);animation:up .7s cubic-bezier(.16,1,.3,1) .7s both}
.meta code{font:inherit;color:var(--body);overflow-wrap:anywhere}
footer{position:relative;display:flex;align-items:center;justify-content:center;gap:8px;padding:24px 16px;border-top:1px solid #23252a;font-size:13px;color:var(--faint)}
footer svg{fill:var(--muted)}
@keyframes up{from{opacity:0;transform:translateY(18px)}}
@keyframes blur{from{opacity:0;filter:blur(12px);transform:translateY(14px)}}
@keyframes float{50%{transform:translateY(-6px)}}
@keyframes tw{50%{opacity:.45}}
@keyframes spin{to{transform:translate(-50%,-50%) rotate(360deg)}}
@keyframes pulse{0%{box-shadow:0 0 0 0 var(--ring)}70%,100%{box-shadow:0 0 0 7px transparent}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
`.trim();

const RINGS = (() => {
    let s = '<svg class="rings" viewBox="0 0 820 820" aria-hidden="true" fill="none" stroke="#fff">';
    for (const r of [140, 230, 320, 400]) s += `<circle cx="410" cy="410" r="${r}" stroke-width="1"/>`;
    for (let a = 0; a < 360; a += 6) {
        const rad = (a * Math.PI) / 180;
        const r1 = 400;
        const r2 = a % 30 === 0 ? 386 : 394;
        s += `<line x1="${(410 + r1 * Math.cos(rad)).toFixed(1)}" y1="${(410 + r1 * Math.sin(rad)).toFixed(1)}" x2="${(410 + r2 * Math.cos(rad)).toFixed(1)}" y2="${(410 + r2 * Math.sin(rad)).toFixed(1)}" stroke-width="1"/>`;
    }
    return s + '</svg>';
})();

const MARK = '<svg width="14" height="14" viewBox="0 0 18 18" aria-hidden="true"><path d="M9 1a8 8 0 0 1 8 8h-3a5 5 0 0 0-5-5z"/><path d="M9 17a8 8 0 0 1-8-8h3a5 5 0 0 0 5 5z"/><circle cx="9" cy="9" r="2.4"/></svg>';

function page(code) {
    const c = texts.codes[String(code)];
    if (!c) throw new Error(`errorPages.codes.${code} missing in tr.json`);
    // Server faults use the red dot; client-side and planned states amber.
    const serverFault = code >= 500 && code !== 503;
    const dot = serverFault ? '--dot:var(--alert);--ring:rgba(229,100,95,.55)' : '--dot:var(--warn);--ring:rgba(226,163,59,.5)';
    return `<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${esc(c.title)}</title>
<style>${CSS}</style>
</head>
<body style="${dot}">
<div class="bg" aria-hidden="true"><div class="dots"></div><div class="glow"></div>${RINGS}</div>
<main>
<div class="status"><i></i><span>${esc(c.status)}</span></div>
${halftone(code)}
<h1>${esc(c.headline)}</h1>
<p class="lead">${esc(c.body)}</p>
<div class="actions"><a class="btn primary" href="/">${esc(texts.home)}</a><a class="btn secondary" href="">${esc(texts.retry)}</a></div>
<p class="meta">${esc(texts.requestId)} <code>{{requestId}}</code> · {{host}} · {{time}}</p>
</main>
<footer>${MARK}<span>${esc(texts.footer)}</span></footer>
</body>
</html>
`;
}

for (const code of CODES) fs.writeFileSync(path.join(ROOT, 'staticPages', `${code}.html`), page(code));
process.stdout.write(`wrote ${CODES.length} error pages\n`);
