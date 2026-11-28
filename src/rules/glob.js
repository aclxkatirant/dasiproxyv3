'use strict';

// Safe glob matching for rules: "*" matches any run of characters (also
// "/"), "?" exactly one. No regular expressions are built from user input.
// The matcher is the classic two-pointer walk with one backtrack point, so
// the worst case is O(pattern x input) with both lengths capped: a hostile
// pattern such as "*a*a*a*a*b" cannot hang the event loop.

const MAX_PATTERN = 256;
const MAX_INPUT = 4096;

// Returns a function (string) => boolean, or throws on an invalid pattern.
function compileGlob(pattern, { caseInsensitive = false } = {}) {
    if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > MAX_PATTERN) throw new Error('glob.length');
    // Collapse runs of "*": they mean the same and only cost time.
    const p = (caseInsensitive ? pattern.toLowerCase() : pattern).replace(/\*{2,}/g, '*');
    if (!p.includes('*') && !p.includes('?')) return (s) => (caseInsensitive ? String(s).toLowerCase() : String(s)) === p;
    return (input) => {
        let s = String(input);
        if (s.length > MAX_INPUT) s = s.slice(0, MAX_INPUT);
        if (caseInsensitive) s = s.toLowerCase();
        let si = 0;
        let pi = 0;
        let star = -1;
        let mark = 0;
        while (si < s.length) {
            if (pi < p.length && (p[pi] === '?' || p[pi] === s[si])) {
                si++;
                pi++;
            } else if (pi < p.length && p[pi] === '*') {
                star = pi++;
                mark = si;
            } else if (star !== -1) {
                pi = star + 1;
                si = ++mark;
            } else return false;
        }
        while (pi < p.length && p[pi] === '*') pi++;
        return pi === p.length;
    };
}

module.exports = { compileGlob, MAX_PATTERN, MAX_INPUT };
