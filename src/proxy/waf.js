'use strict';

// Small URL WAF (B10). Checks the request target (path + query) after URL
// decoding, twice, so %252e%252e/ cannot hide "../". Each rule has a name for
// logs. Rules are narrow on purpose: a false positive breaks a real site,
// while the backend still has to validate input anyway.

const RULES = [
    ['traversal', /(^|[/\\])\.\.([/\\]|$)/],
    ['dotfile', /\/\.(env|git|svn|hg|htaccess|htpasswd|aws|ssh|docker)(\/|$|\.|\?)/i],
    ['system-file', /\/etc\/(passwd|shadow)|\/proc\/self\/|win\.ini|boot\.ini/i],
    ['sqli', /\bunion\b[\s/*+]+(all[\s/*+]+)?select\b|\bselect\b.+\bfrom\b.+\binformation_schema\b|'\s*or\s+'?\d+'?\s*=\s*'?\d+/i],
    ['xss', /<script[\s/>]|javascript:|<svg[^>]*\son\w+\s*=|<img[^>]*\son\w+\s*=/i],
    ['php-injection', /base64_decode\s*\(|\beval\s*\(|php:\/\/(input|filter)/i],
    ['null-byte', /\0/],
];

function decode(s) {
    try {
        return decodeURIComponent(s);
    } catch {
        return null;
    }
}

// Returns null (clean), 'bad-encoding', or the name of the matching rule.
function inspect(url) {
    const once = decode(url);
    if (once === null) return 'bad-encoding';
    const twice = once.includes('%') ? decode(once) || once : once;
    for (const [name, re] of RULES) {
        if (re.test(once) || (twice !== once && re.test(twice))) return name;
    }
    return null;
}

module.exports = { inspect, RULES };
