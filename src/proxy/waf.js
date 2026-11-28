'use strict';

// Small URL WAF (B10). Checks the request target (path + query) after URL
// decoding, twice, so %252e%252e/ cannot hide "../". Each rule has a name for
// logs. Rules are narrow on purpose: a false positive breaks a real site,
// while the backend still has to validate input anyway.

// Rules must stay linear-time: no nested or overlapping unbounded quantifiers.
const RULES = [
    ['traversal', /(^|[/\\=?&])\.\.([/\\]|$)/],
    ['dotfile', /\/\.(env|git|svn|hg|htaccess|htpasswd|aws|ssh|docker)(\/|$|\.|\?)/i],
    ['system-file', /\/etc\/(passwd|shadow)|\/proc\/self\/|win\.ini|boot\.ini/i],
    ['sqli', /\bunion\b[\s/*+]{1,20}(all[\s/*+]{1,20})?select\b|\binformation_schema\b|'\s{0,5}or\s{1,5}'?\d{1,10}'?\s{0,5}=\s{0,5}'?\d/i],
    ['xss', /<script[\s/>]|javascript:|<(svg|img)\b[^>]{0,200}\son\w{1,20}\s{0,5}=/i],
    ['php-injection', /base64_decode\s{0,5}\(|\beval\s{0,5}\(|php:\/\/(input|filter)/i],
    ['null-byte', /\0/],
];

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
    const twice = once.includes('%') ? lenientDecode(once) : once;
    for (const [name, re] of RULES) {
        if (re.test(once) || (twice !== once && re.test(twice))) return name;
    }
    return null;
}

module.exports = { inspect, RULES };
