'use strict';

// One-time password generator for new accounts and password resets.
// Runs in the browser (window.DasiiPassword) and in Node (tests).
//
// 20 characters from an alphabet without look-alikes (no 0 O 1 l I).
// Random bytes come from crypto.getRandomValues; bytes that would make the
// first characters of the alphabet more likely are thrown away (rejection
// sampling), so every character is equally likely: no modulo bias.
// The random source can be injected for tests.

(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) module.exports = api;
    else root.DasiiPassword = api;
})(typeof self !== 'undefined' ? self : this, () => {
    const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
    const DEFAULT_LENGTH = 20;

    // fill(Uint8Array) fills the array with random bytes.
    function generate(length = DEFAULT_LENGTH, fill) {
        const source = fill || ((buf) => crypto.getRandomValues(buf));
        const n = ALPHABET.length;
        const limit = 256 - (256 % n);
        let out = '';
        while (out.length < length) {
            const buf = new Uint8Array(length * 2);
            source(buf);
            for (let i = 0; i < buf.length && out.length < length; i++) {
                if (buf[i] >= limit) continue;
                out += ALPHABET[buf[i] % n];
            }
        }
        return out;
    }

    return { generate, ALPHABET, DEFAULT_LENGTH };
});
