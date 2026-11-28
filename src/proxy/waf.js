'use strict';

// Small URL WAF (B10). Checks the request target (path + query) after URL
// decoding, twice, so %252e%252e/ cannot hide "../". Each rule has a name for
// logs. Rules are narrow on purpose: a false positive breaks a real site,
// while the backend still has to validate input anyway.

// Rules run on the decoded text and on a normalized copy (comments removed,
// whitespace and "+" runs collapsed), so padding cannot push a match out of reach.
// Rules must stay linear-time: no nested or overlapping quantifiers.
const RULES = [
    ['traversal', (s) => /(^|[/\\=?&])\.\.([/\\]|$)/.test(s)],
    ['dotfile', (s) => /\/\.(env|git|svn|hg|htaccess|htpasswd|aws|ssh|docker)(\/|$|\.|\?)/i.test(s)],
    ['system-file', (s) => /\/etc\/(passwd|shadow)|\/proc\/self\/|win\.ini|boot\.ini/i.test(s)],
    ['sqli', (s) => /\bunion (all )?select\b|\binformation_schema\b|' ?or '?\d+'? ?= ?'?\d/i.test(s)],
    // An event handler counts only together with a tag that runs it.
    ['xss', (s) => /<script\b|javascript:/i.test(s) || (/<(svg|img|iframe|body|details|video|audio)\b/i.test(s) && /\son\w+ ?=/i.test(s))],
    ['php-injection', (s) => /base64_decode ?\(|\beval ?\(|php:\/\/(input|filter)/i.test(s)],
    ['null-byte', (s) => s.includes('\0')],
];

// Removes /* ... */ comments (an unclosed one runs to the end) and collapses
// whitespace and '+' runs. Linear: indexOf only.
function normalize(s) {
    let out = '';
    let i = 0;
    for (;;) {
        const start = s.indexOf('/*', i);
        if (start < 0) {
            out += s.slice(i);
            break;
        }
        out += s.slice(i, start) + ' ';
        const end = s.indexOf('*/', start + 2);
        if (end < 0) break;
        i = end + 2;
    }
    return out.replace(/[\s+]+/g, ' ');
}

const MAX_URL = 8192;

function decode(s) {
    try {
        return decodeURIComponent(s);
    } catch {
        return null;
    }
}

// Decodes every valid %XX and keeps the rest. It never fails, so a stray "%"
// cannot switch off the second pass.
const lenientDecode = (s) => s.replace(/%([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));

// Returns null (clean), 'bad-encoding', 'too-long', or the matching rule name.
function inspect(url) {
    if (url.length > MAX_URL) return 'too-long';
    const once = decode(url);
    if (once === null) return 'bad-encoding';
    // Raw forms too: stripping "/*...*/" could hide a path such as /*/../etc.
    const twice = once.includes('%') ? lenientDecode(once) : once;
    const forms = [...new Set([once, normalize(once), twice, normalize(twice)])];
    for (const [name, match] of RULES) {
        if (forms.some(match)) return name;
    }
    return null;
}

module.exports = { inspect, RULES };
